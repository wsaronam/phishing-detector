from dataclasses import dataclass
from urllib.parse import urlparse
import tldextract




# Splits hostnames using the Public Suffix List (the list browsers use to know
# that "co.uk" is one domain ending, like "com").
#   suffix_list_urls=() -> use the copy bundled with the package; never download it
#   cache_dir=None      -> don't write cache files to disk
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)



@dataclass(frozen=True)
class DomainParts:
    '''
    'login.paypal.secure-verify.top' -> subdomain='login.paypal', name='secure-verify', suffix='top'
    'www.paypal.co.uk'               -> subdomain='www',          name='paypal',        suffix='co.uk'
    '''
    subdomain: str
    name: str
    suffix: str

    @property
    def registered_domain(self) -> str:
        '''
        The part someone actually registered and controls, e.g. "secure-verify.top".
        '''
        return f'{self.name}.{self.suffix}'


def split_domain(url: str) -> DomainParts | None:
    '''
    Splits a URL's hostname into its parts. Returns None when there is no real
    domain name (missing hostname, an IP address, "localhost").
    '''
    hostname = urlparse(url).hostname
    if not hostname:
        return None
    parts = _extract(hostname)
    if not parts.domain or not parts.suffix:
        return None
    return DomainParts(parts.subdomain.lower(), parts.domain.lower(), parts.suffix.lower())