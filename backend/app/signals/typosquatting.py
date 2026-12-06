from app.signals.base import Signal
from app.models.schemas import SignalResult
from app.signals.domain import DomainParts, split_domain
from app.signals.tld import SUSPICIOUS_TLDS
from rapidfuzz.distance import Levenshtein




# Use this to update brands that are commonly impersonated.
# Add more to this list here
# Maybe we can make this into a config file in the future
COMMONLY_IMPERSONATED_BRANDS = {
    "paypal", "google", "microsoft", "amazon", "apple", "facebook",
    "netflix", "instagram", "linkedin", "bankofamerica", "wellsfargo",
    "chase", "dropbox", "adobe", "ebay"
}

# Big brands usually own their name on these endings and on country endings
# (paypal.co.uk, amazon.de). Anything else with the exact brand name is suspicious.
MAINSTREAM_SUFFIXES = {'com', 'net', 'org'}

# Pieces shorter than this are too common to compare ("my", "go", "at"...)
MIN_CHUNK_LENGTH = 3



def max_suspicious_distance(brand: str) -> int:
    '''
    How many typed letters may differ for a name to count as a look-alike.
    Short brands need a stricter limit: "okay" is only 2 edits from "ebay".
    '''
    return 1 if len(brand) <= 5 else 2


def _chunks(text: str) -> list[str]:
    '''
    "login.paypal" -> ["login", "paypal"]; "secure-amaz0n" -> ["secure-amaz0n", "secure", "amaz0n"]
    '''
    pieces = [text] + text.replace('.', '-').split('-')
    return [piece for piece in dict.fromkeys(pieces) if len(piece) >= MIN_CHUNK_LENGTH]


def _looks_like_official_ending(parts: DomainParts) -> bool:
    '''
    True for paypal.com, paypal.de, paypal.co.uk; False for paypal.tk, paypal.top.
    '''
    last_label = parts.suffix.rsplit('.', 1)[-1]
    if last_label in SUSPICIOUS_TLDS:
        return False
    is_country_ending = len(last_label) == 2  # country endings are two letters
    return parts.suffix in MAINSTREAM_SUFFIXES or is_country_ending



class TyposquattingSignal(Signal):
    name = 'typosquatting'
    weight = 50


    def _result(self, flagged: bool, detail: str) -> SignalResult:
        return SignalResult(name=self.name, flagged=flagged, detail=detail, weight=self.weight)


    @staticmethod
    def _closest_brand(word: str) -> tuple[str, int]:
        '''
        The known brand with the smallest edit distance to `word`.
        '''
        brand = min(COMMONLY_IMPERSONATED_BRANDS, key=lambda b: Levenshtein.distance(word, b))
        return brand, Levenshtein.distance(word, brand)


    async def analyze(self, url: str) -> SignalResult:
        parts = split_domain(url)
        if parts is None:
            return self._result(False, 'Could not determine a domain name to compare with brands')

        # 1. The exact brand name as the domain: fine on normal endings, suspicious elsewhere
        if parts.name in COMMONLY_IMPERSONATED_BRANDS:
            if _looks_like_official_ending(parts):
                return self._result(False, f'Domain \'{parts.registered_domain}\' uses the brand name on a normal domain ending')
            return self._result(
                True,
                f'Brand name \'{parts.name}\' on an unusual domain ending (.{parts.suffix}); '
                f'the real {parts.name} does not use it',
            )

        # 2. A brand hidden in the subdomain: "paypal.com.account-check.xyz"
        for piece in _chunks(parts.subdomain):
            if piece in COMMONLY_IMPERSONATED_BRANDS:
                return self._result(
                    True,
                    f'Brand \'{piece}\' appears in the subdomain, but the real domain is '
                    f'\'{parts.registered_domain}\'',
                )

        # 3. A look-alike of a brand: "paypa1", "secure-amaz0n", "gooogle"
        for piece in _chunks(parts.name):
            brand, distance = self._closest_brand(piece)
            if distance == 0:
                return self._result(True, f'Domain \'{parts.name}\' contains the brand name \'{brand}\'')
            if distance <= max_suspicious_distance(brand):
                return self._result(
                    True,
                    f'Domain \'{parts.name}\' closely resembles known brand \'{brand}\' '
                    f'(edit distance: {distance})',
                )

        return self._result(False, 'Domain does not closely resemble any known brand listed here')