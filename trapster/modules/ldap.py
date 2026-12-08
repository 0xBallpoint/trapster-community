import os
import random
from datetime import UTC, datetime

from pyasn1.codec.ber import decoder
from pyasn1.error import PyAsn1Error

from trapster.libs import ldapasn1
from trapster.libs.ntlm import (
    build_ntlm_type2,
    extract_ntlm,
    netntlm_hash,
    ntlm_nt_response_len,
    parse_ntlm_type3,
    wrap_spnego,
)
from trapster.modules.base import BaseHoneypot, BaseProtocol


def windows_ber(data):
    '''
    Re-encode BER like Active Directory: every constructed element (SEQUENCE, SET,
    LDAP operation) gets a 4-byte long-form length (84 xx xx xx xx), primitive values
    keep their short length. pyasn1 always writes the shortest form, which no DC does.
    '''
    out, p = b"", 0
    while p < len(data):
        tag, first = data[p], data[p + 1]
        header = 2
        if first & 0x80:
            header += first & 0x7F
            length = int.from_bytes(data[p + 2:p + header], "big")
        else:
            length = first
        value = data[p + header:p + header + length]
        if tag & 0x20:
            value = windows_ber(value)
            out += bytes([tag]) + b"\x84" + len(value).to_bytes(4, "big") + value
        else:
            out += data[p:p + header] + value
        p += header + length
    return out


# Active Directory's MaxReceiveBuffer default
MAX_MESSAGE = 10485760


def message_length(data):
    """
    Length of the LDAP message (a BER SEQUENCE) at the start of `data`, from its header;
    None until the header is complete. ValueError if it isn't one, or is too large.
    """
    if len(data) < 2:
        return None
    if data[0] != 0x30:
        raise ValueError("not an LDAPMessage")
    if data[1] < 0x80:
        return 2 + data[1]
    size = data[1] & 0x7F
    if not 1 <= size <= 4:
        raise ValueError("unsupported length")
    if len(data) < 2 + size:
        return None
    length = 2 + size + int.from_bytes(data[2:2 + size], "big")
    if length > MAX_MESSAGE:
        raise ValueError("message too large")
    return length


class LdapProtocol(BaseProtocol):

    # DSID and version tag vary per Windows Server version
    _dsid_map = {
        'Windows2008Domain':   ('DSID-0C09044E', 'v1db1'),
        'Windows2008R2Domain': ('DSID-0C0904DC', 'v2580'),
        'Windows2012Domain':   ('DSID-0C09052D', 'v2f4f'),
        'Windows2012R2Domain': ('DSID-0C090484', 'v3ff3'),
        'WinThreshold':        ('DSID-0C090569', 'v4f7c'),  # Server 2016/2019/2022
    }
    # Default user objects present in a freshly promoted AD domain controller.
    # and the domain controller itself
    _common_users = set({
        'administrator', 'guest', 'krbtgt',
    })

    def __init__(self, config=None):
        self.protocol_name = "ldap"
        self.config = config or {}
        self.config.setdefault('hostname', 'DC01')
        self.config.setdefault('domain', 'corp.local')
        self.config.setdefault('level', 'WinThreshold')

        # hostname: new global key, falls back to legacy 'server' key
        self._hostname = self.config.get('hostname') or self.config.get('server', 'DC01')
        self._common_users.update(set([self._hostname.lower()+'$']))

        # domain: new format is full FQDN (e.g. 'corp.local')
        # legacy format uses separate 'domain' + 'tld' keys (e.g. 'corp' + 'local')
        raw_domain = self.config.get('domain')
        if '.' not in raw_domain:
            # legacy: domain is just the label, tld is separate
            raw_domain = f"{raw_domain}.{self.config.get('tld', 'local')}"
        self._dc_parts = raw_domain.split('.')  # ['corp', 'local']
        self._fqdn = raw_domain                 # 'corp.local'
        self._netbios_domain = self._dc_parts[0]


        level = self.config.get('level')
        self._dsid, self._vtag = self._dsid_map.get(level, self._dsid_map['WinThreshold'])
        # Windows release of a DC at this functional level (NTLM Version field)
        self._os_version = {
            'Windows2008Domain': (6, 0, 6002), 'Windows2008R2Domain': (6, 1, 7601),
            'Windows2012Domain': (6, 2, 9200), 'Windows2012R2Domain': (6, 3, 9600),
        }.get(level, (10, 0, 17763))
        self._known_users = self._common_users

        self.functionality_level = self.get_functionality_level(self.config.get('level'))
        self._highest_committed_usn = str(random.randint(40000, 200000))
        self._ntlm_challenge = None  # set when we issue a Type 2 challenge

    def _ldap_bind_error_nt_status_hex(self, bind_name: str) -> str:
        """Return LDAP bind subcode: bad DN (2030), unknown user (525), bad password (52e)."""
        candidate = (bind_name or '').strip()
        if not candidate:
            return '2030'

        username = ''
        cand_lower = candidate.lower()
        base_dn = ','.join(f'dc={p}' for p in self._dc_parts)
        if '=' in candidate and ',' in candidate:
            # DN bind: must target this naming context, and carry a user-ish first RDN.
            if not (cand_lower.endswith(',' + base_dn) or cand_lower == base_dn):
                return '2030'
            first_rdn = candidate.split(',', 1)[0]
            if '=' not in first_rdn:
                return '2030'
            rdn_type, rdn_value = first_rdn.split('=', 1)
            if rdn_type.strip().lower() not in ('cn', 'uid', 'samaccountname', 'userprincipalname'):
                return '2030'
            username = rdn_value.strip().lower()
            if not username:
                return '2030'
        elif '@' in cand_lower:
            # UPN bind.
            user_part, domain_part = cand_lower.rsplit('@', 1)
            if domain_part != self._fqdn.lower() or not user_part:
                return '2030'
            username = user_part
        if '\\' in candidate:
            dom, _ = candidate.split('\\', 1)
            dom_lower = dom.lower()
            if dom_lower != self._netbios_domain.lower() and dom_lower != self._fqdn.lower():
                return '2030'
            username = candidate.split('\\', 1)[1].strip().lower()
            if not username:
                return '2030'
        if not username:
            # Plain account name: treat as naming-context valid but unknown unless common.
            username = cand_lower

        if username in self._known_users:
            return '52e'
        return '525'

    def _bind_diagnostic_message(self, bind_name: str, data: str = '') -> str:
        data = data or self._ldap_bind_error_nt_status_hex(bind_name)
        return (
            f'80090308: LdapErr: {self._dsid}, comment: AcceptSecurityContext error, data {data}, {self._vtag}'
        )

    def connection_made(self, transport) -> None:
        self.transport = transport
        self.buffer = b""
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)

    def data_received(self, data):
        # process request
        self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)

        # A read can hold part of a message, or several: each is handled once complete
        self.buffer += data
        try:
            while (length := message_length(self.buffer)) and len(self.buffer) >= length:
                message, self.buffer = self.buffer[:length], self.buffer[length:]
                try:
                    responses = self.process_request(message)
                except Exception:
                    responses = []
                self.send_responses(responses)
        except ValueError:
            self.transport.close()

    def process_request(self, request):
        ldapMessage, _ = decoder.decode(request, asn1Spec=ldapasn1.LDAPMessage())

        # dispatch message
        (response_ops, message_id) = self.dispatch(ldapMessage)
        ldapResponses = []

        if response_ops:
            for response_op in response_ops:
                ldapResponse = ldapasn1.LDAPMessage()
                ldapResponse['messageID'] = message_id
                ldapResponse['protocolOp'].setComponentByType(response_op.getTagSet(), response_op)
                ldapResponses.append(ldapResponse)

        return ldapResponses


    def dispatch(self, ldapMessage):
        message_id = ldapMessage['messageID']
        protocolOp = ldapMessage['protocolOp']
        name = protocolOp.getName()

        msgs=[]

        if name == 'bindRequest':
            msgs.append(self.bind_response(protocolOp))
        elif name == 'searchRequest':
            response = self.searchrequest_response(protocolOp)
            msgs.append(response)
            # SearchResultEntry must be followed by SearchResultDone to complete the sequence.
            # For error cases, searchrequest_response already returns a SearchResultDone.
            if isinstance(response, ldapasn1.SearchResultEntry):
                msgs.append(self.searchresult_done())
        elif name == 'unbindRequest':
            self.transport.close()
        elif name == 'abandonRequest':
            pass  # client is abandoning a request, no response needed
        else:
            pass  # unknown operation — do not close, let the client move on

        return (msgs, message_id)


    def bind_response(self, protocolOp):
        try:
            bind_name = str(protocolOp['bindRequest']['name'])
        except Exception:
            bind_name = ''

        authentication = protocolOp['bindRequest']['authentication'].getName()
        msg = ldapasn1.BindResponse()

        if authentication == 'simple':
            username = bind_name
            password = str(protocolOp['bindRequest']['authentication']['simple'])

            if password == '':
                # anonymous bind, allow
                msg['resultCode'] = 0
                msg['matchedDN'] = ''
                msg['diagnosticMessage'] = ''
                self.logger.log(self.protocol_name + "." + self.logger.QUERY, self.transport, extra={'username': username})
            else:
                # credential bind, disallow
                msg['resultCode'] = 49
                msg['matchedDN'] = ''
                msg['diagnosticMessage'] = self._bind_diagnostic_message(username)
                self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={'username': username, 'password': password})

        elif authentication == 'sicilyPackageDiscovery':
            # Microsoft Sicily: the packages the server offers, ";"-separated, in matchedDN
            msg['resultCode'] = 0
            msg['matchedDN'] = 'NTLM'
            msg['diagnosticMessage'] = ''

        elif authentication == 'sicilyNegotiate':
            # Microsoft Sicily (NTLM) — Type 1: raw NTLM bytes, no SPNEGO wrapper.
            # Sicily Phase 1 uses resultCode=0 (success), unlike SASL which uses 14.
            # The Type 2 challenge goes in matchedDN (not serverSaslCreds).
            self._ntlm_challenge = os.urandom(8)
            negotiate = bytes(protocolOp['bindRequest']['authentication']['sicilyNegotiate'])
            type2 = build_ntlm_type2(self._ntlm_challenge, self._hostname, self._fqdn, self._os_version, negotiate)
            msg['resultCode'] = 0   # success — Sicily Phase 1 convention
            msg['matchedDN'] = type2
            msg['diagnosticMessage'] = ''

        elif authentication == 'sicilyResponse':
            # Microsoft Sicily (NTLM) — Type 3: extract and log credentials
            self.ntlm_authenticate(bytes(protocolOp['bindRequest']['authentication']['sicilyResponse']), msg)

        elif authentication == 'sasl':
            try:
                credentials = bytes(protocolOp['bindRequest']['authentication']['sasl']['credentials'])
            except Exception:
                credentials = b''

            ntlm = extract_ntlm(credentials)

            if ntlm and ntlm[8:12] == b'\x01\x00\x00\x00':
                # NTLM Type 1 (Negotiate) — send Type 2 challenge
                self._ntlm_challenge = os.urandom(8)
                type2 = build_ntlm_type2(self._ntlm_challenge, self._hostname, self._fqdn, self._os_version, ntlm)
                msg['resultCode'] = 14  # saslBindInProgress
                msg['matchedDN'] = ''
                msg['diagnosticMessage'] = ''
                msg['serverSaslCreds'] = wrap_spnego(type2)

            elif ntlm and ntlm[8:12] == b'\x03\x00\x00\x00':
                # NTLM Type 3 (Authenticate) — extract and log credentials
                self.ntlm_authenticate(ntlm, msg)

            else:
                msg['resultCode'] = 49
                msg['matchedDN'] = ''
                msg['diagnosticMessage'] = self._bind_diagnostic_message(bind_name)

        return msg

    def ntlm_authenticate(self, type3, msg):
        """NTLM Authenticate: an anonymous one succeeds, like an anonymous simple bind;
        any other fails with the logon failure status, whether the user exists or not."""
        username, domain = parse_ntlm_type3(type3)
        msg['matchedDN'] = ''
        if not username and ntlm_nt_response_len(type3) == 0:
            self.logger.log(self.protocol_name + "." + self.logger.QUERY, self.transport, extra={'username': ''})
            msg['resultCode'] = 0
            msg['diagnosticMessage'] = ''
            return
        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport,
                        extra={'username': username, 'domain': domain,
                               'password': netntlm_hash(type3, self._ntlm_challenge)})
        msg['resultCode'] = 49
        msg['diagnosticMessage'] = self._bind_diagnostic_message('', data='52e')

    # Attributes present on the RootDSE that a presence filter (attr=*) would match
    _ROOTDSE_ATTRIBUTES = frozenset([
        'objectclass', 'namingcontexts', 'defaultnamingcontext', 'rootdomainnamingcontext',
        'configurationnamingcontext', 'schemanamingcontext', 'currenttime', 'highestcommittedusn',
        'dshostname', 'dnsHostname', 'servername', 'dsservicename', 'issynchronized',
        'isglobalcatalogready', 'supportedldapversion', 'supportedldappolicies',
        'supportedcontrol', 'supportedcapabilities', 'supportedsaslmechanisms',
        'ldapservicename', 'subschemasubentry', 'forestfunctionality',
        'domainfunctionality', 'domaincontrollerfunctionality',
    ])

    def _filter_matches_rootdse(self, filter_component):
        """Return True if the filter could match the RootDSE entry."""
        try:
            name = filter_component.getName()
        except Exception:
            return True  # unknown filter structure — let it through

        if name == 'present':
            attr = str(filter_component['present']).lower()
            return attr in self._ROOTDSE_ATTRIBUTES

        if name in ('and', 'or'):
            # match if any sub-filter matches (conservative: return True if any child matches)
            return any(self._filter_matches_rootdse(child) for child in filter_component[name])

        if name == 'not':
            return not self._filter_matches_rootdse(filter_component['not'])

        # equalityMatch, substrings, greaterOrEqual, lessOrEqual, approxMatch, extensibleMatch
        # Extract attribute description from whichever field holds it
        for field in ('equalityMatch', 'substrings', 'greaterOrEqual', 'lessOrEqual',
                      'approxMatch', 'extensibleMatch'):
            try:
                attr = str(filter_component[field]['attributeDesc'] if field != 'substrings'
                           else filter_component[field]['type']).lower()
                return attr in self._ROOTDSE_ATTRIBUTES
            except (PyAsn1Error, KeyError):
                # not the alternative this filter uses
                continue

        return True  # unrecognised — let it through

    def searchrequest_response(self, protocolOp):
        scope = str(protocolOp['searchRequest']['scope'])
        msg = ldapasn1.SearchResultDone()

        try:
            base_object = protocolOp['searchRequest']['baseObject']
        except KeyError:
            base_object = ""

        self.logger.log(self.protocol_name + "." + self.logger.QUERY, self.transport, extra={
            'scope': scope, 
            'baseObject': str(base_object)
        })

        if scope == 'baseObject':
            # Return RootDSE only if the filter matches attributes that actually exist on it.
            # A real AD RootDSE has objectClass but not sAMAccountName, userPrincipalName, etc.
            # Unsupported filters return an empty result (SearchResultDone, resultCode=0).
            if not self._filter_matches_rootdse(protocolOp['searchRequest']['filter']):
                msg['resultCode'] = 0
                msg['matchedDN'] = ''
                msg['diagnosticMessage'] = ''
                return msg

            attributes = protocolOp['searchRequest']['attributes']
            attributes_search_values = [attr._value.decode(errors='backslashreplace') for attr in attributes]

            msg = self.searchresentry_response(attributes_search_values)

        else:
            msg['resultCode'] = 1
            msg['matchedDN'] = ''
            msg['diagnosticMessage'] = 'errorMessage: 000004DC: LdapErr: DSID-0C090C21, comment: In order to perform this operation a successful bind must be completed on the connection., data 0, v4f7c'
        
        return msg

    def get_functionality_level(self, value: str):
        # Functionality level from : https://learn.microsoft.com/fr-fr/powershell/module/activedirectory/set-addomainmode?view=windowsserver2022-ps

        identifier = [
            'Windows2008Domain',
            'Windows2008R2Domain',
            'Windows2012Domain',
            'Windows2012R2Domain',
            'WinThreshold', # Windows Server 2016
        ]
        # msDS-Behavior-Version: 3 = 2008, 4 = 2008 R2, 5 = 2012, 6 = 2012 R2, 7 = 2016 and later
        try:
            return str(identifier.index(value) + 3)
        except ValueError:
            return str(7) # default to 2016

    def searchresentry_response(self, attributes_search_values):
        # rootDSE attributes, in the order a Windows Server domain controller returns them
        dc_str = ','.join(f'DC={p}' for p in self._dc_parts)
        attributes_values = {
            'currentTime': datetime.now(UTC).strftime('%Y%m%d%H%M%S.0Z'),
            'subschemaSubentry' : f"CN=Aggregate,CN=Schema,CN=Configuration,{dc_str}",
            'dsServiceName': f"CN=NTDS Settings,CN={self._hostname},CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,{dc_str}",
            'namingContexts' : [
                dc_str,
                f"CN=Configuration,{dc_str}",
                f"CN=Schema,CN=Configuration,{dc_str}",
                f"DC=DomainDnsZones,{dc_str}",
                f"DC=ForestDnsZones,{dc_str}",
            ],
            'defaultNamingContext': dc_str,
            'rootDomainNamingContext': dc_str,
            'configurationNamingContext': f"CN=Configuration,{dc_str}",
            'schemaNamingContext' : f"CN=Schema,CN=Configuration,{dc_str}",
            'serverName' : f"CN={self._hostname},CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,{dc_str}",
            'supportedControl': [
                '1.2.840.113556.1.4.319','1.2.840.113556.1.4.801','1.2.840.113556.1.4.473','1.2.840.113556.1.4.528','1.2.840.113556.1.4.417','1.2.840.113556.1.4.619','1.2.840.113556.1.4.841','1.2.840.113556.1.4.529','1.2.840.113556.1.4.805','1.2.840.113556.1.4.521','1.2.840.113556.1.4.970','1.2.840.113556.1.4.1338','1.2.840.113556.1.4.474','1.2.840.113556.1.4.1339','1.2.840.113556.1.4.1340','1.2.840.113556.1.4.1413','2.16.840.1.113730.3.4.9','2.16.840.1.113730.3.4.10','1.2.840.113556.1.4.1504','1.2.840.113556.1.4.1852','1.2.840.113556.1.4.802','1.2.840.113556.1.4.1907','1.2.840.113556.1.4.1948','1.2.840.113556.1.4.1974','1.2.840.113556.1.4.1341','1.2.840.113556.1.4.2026','1.2.840.113556.1.4.2064','1.2.840.113556.1.4.2065','1.2.840.113556.1.4.2066','1.2.840.113556.1.4.2090','1.2.840.113556.1.4.2205','1.2.840.113556.1.4.2204','1.2.840.113556.1.4.2206','1.2.840.113556.1.4.2211','1.2.840.113556.1.4.2239','1.2.840.113556.1.4.2255','1.2.840.113556.1.4.2256','1.2.840.113556.1.4.2309','1.2.840.113556.1.4.2330','1.2.840.113556.1.4.2354'
            ],
            'supportedLDAPVersion': [
              '3', '2'
            ],
            'supportedLDAPPolicies': [
                'MaxPoolThreads','MaxPercentDirSyncRequests','MaxDatagramRecv','MaxReceiveBuffer','InitRecvTimeout','MaxConnections','MaxConnIdleTime','MaxPageSize','MaxBatchReturnMessages','MaxQueryDuration','MaxDirSyncDuration','MaxTempTableSize','MaxResultSetSize','MinResultSets','MaxResultSetsPerConn','MaxNotificationPerConn','MaxValRange','MaxValRangeTransitive','ThreadMemoryLimit','SystemMemoryLimitPercent'
            ],
            'highestCommittedUSN': self._highest_committed_usn,
            'supportedSASLMechanisms': [
                'GSSAPI', 'GSS-SPNEGO', 'EXTERNAL', 'DIGEST-MD5'
            ],
            'dnsHostName': f"{self._hostname}.{self._fqdn}",
            'ldapServiceName': f"{self._fqdn}:{self._hostname}$@{self._fqdn.upper()}",
            'supportedCapabilities' : [
                '1.2.840.113556.1.4.800','1.2.840.113556.1.4.1670','1.2.840.113556.1.4.1791','1.2.840.113556.1.4.1935','1.2.840.113556.1.4.2080','1.2.840.113556.1.4.2237'
            ],
            'isSynchronized': 'TRUE',
            'isGlobalCatalogReady': 'TRUE',
            'domainFunctionality': self.functionality_level,
            'forestFunctionality': self.functionality_level,
            'domainControllerFunctionality': self.functionality_level,
        }
  
        # No attribute list, or "*": every attribute. Attribute names are case-insensitive.
        requested = {name.lower() for name in attributes_search_values}
        if not requested or '*' in requested:
            filtered_values = attributes_values
        else:
            filtered_values = {k: v for k, v in attributes_values.items() if k.lower() in requested}

        # Create a list to hold PartialAttribute objects
        partial_attributes = []
        msg = ldapasn1.SearchResultEntry()
        msg['objectName']=''
        
        # loop on the configuration dictionary 
        for attribute_name, attribute_value in filtered_values.items():
            att = ldapasn1.PartialAttribute()
            att['type'] = attribute_name

            # Check if the attribute value is a set or a single value
            if isinstance(attribute_value, list):
                for i in range(len(attribute_value)):
                   att['vals'].setComponentByPosition(i, attribute_value[i])
            else:
                att['vals'].setComponentByPosition(0, attribute_value)

            partial_attributes.append(att)

        # Set the attributes in the SearchResultEntry message
        msg['attributes'] = ldapasn1.PartialAttributeList()
        for idx, attribute in enumerate(partial_attributes):
            msg['attributes'].setComponentByPosition(idx, attribute)
       
        return msg


    def searchresult_done(self):
        msg = ldapasn1.SearchResultDone()
        msg['resultCode'] = 0
        msg['matchedDN'] = ''
        msg['diagnosticMessage'] = ''
        return msg

    def send_responses(self, responses):
        # The replies to one request in a single write, as a DC does (entry and
        # done in one segment): impacket reads them with one recv()
        try:
            data = b"".join(windows_ber(ldapasn1.encoder.encode(response)) for response in responses)
        except Exception:
            self.transport.close()
            return
        if data:
            self.transport.write(data)
        

class LdapHoneypot(BaseHoneypot):
    """common class to all trapster instance"""
    service_name = "ldap"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        self.handler = self.factory(LdapProtocol, config=config)
