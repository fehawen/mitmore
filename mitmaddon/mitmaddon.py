import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

from mitmproxy import ctx, exceptions
from publicsuffix2 import get_sld, get_tld


def dns_name(value):
    value = value.lower().removesuffix('.')
    if len(value) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')):
        raise ValueError('invalid DNS name')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError('IP addresses are unsupported')


def normalize_url(value):
    if re.search(r'[\s\\\x00-\x1f\x7f]|%(?![0-9a-fA-F]{2})', value):
        raise ValueError('invalid URL')
    u = urlsplit(value)
    if u.scheme not in ('http', 'https') or not u.hostname or u.username is not None:
        raise ValueError('unsupported URL')
    if not re.fullmatch(r'[a-zA-Z0-9.-]+(?::[0-9]+)?', u.netloc):
        raise ValueError('invalid authority')
    host = dns_name(u.hostname)
    port = u.port
    if port == 0:
        raise ValueError('invalid port')
    # Retain the original path, query and fragment, including empty delimiters.
    suffix = value.split('://', 1)[1][len(u.netloc):]
    authority = host
    if port is not None and port != (443 if u.scheme == 'https' else 80):
        authority += ':' + u.netloc.rsplit(':', 1)[1]
    return u.scheme + '://' + authority + (suffix if suffix.startswith('/') else '/' + suffix)


def record(flow):
    url = normalize_url(flow.request.url)
    host = urlsplit(url).hostname
    domain = get_sld(host, strict=True)
    if not domain or domain == get_tld(host, strict=True):
        raise ValueError('no registrable domain')
    timestamp = datetime.fromtimestamp(flow.request.timestamp_start, timezone.utc)
    evidence = {
        'source': 'mitmproxy',
        'observed_at': timestamp.isoformat().replace('+00:00', 'Z'),
        'method': flow.request.method,
        'request_headers': list(flow.request.headers.items(multi=True)),
    }
    if flow.response is not None:
        evidence['response_headers'] = list(flow.response.headers.items(multi=True))
        evidence['status_code'] = flow.response.status_code
        content_type = flow.response.headers.get('content-type')
        if content_type:
            evidence['content_type'] = content_type
    return {'schema_version': 1, 'domain': domain, 'url': url, 'evidence': [evidence]}



class MitmRecon:
    def __init__(self):
        self.emitted = 0
        self.invalid = 0

    def running(self):
        if ctx.options.server or not ctx.options.rfile:
            raise exceptions.OptionsError('mitmaddon requires offline capture reading (-nr FILE)')

    def request(self, flow):
        # During offline loading the saved response is already attached.
        if ctx.options.server or not ctx.options.rfile:
            return
        try:
            item = record(flow)
        except (ValueError, TypeError, OverflowError, OSError):
            self.invalid += 1
            return
        print(json.dumps(item, ensure_ascii=True, separators=(',', ':')))
        self.emitted += 1

    def done(self):
        print(f'emitted={self.emitted} invalid={self.invalid}', file=sys.stderr)


addons = [MitmRecon()]
