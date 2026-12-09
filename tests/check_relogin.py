#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run against an OIDC-enabled Filestash test instance with only fixture data.

Usage: python3 tests/check_relogin.py http://127.0.0.1:8334
Use --host to set the expected virtual host when testing a backend directly.
The invalid cookie exercises the same rejection path as an expired token;
this check does not perform an authenticated OIDC login.
"""

import argparse
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base_url')
    parser.add_argument('--host')
    args = parser.parse_args()
    client = urllib.request.build_opener(NoRedirect())
    base = args.base_url.rstrip('/')
    cases = (
        ('/api/config', False, {200}),
        ('/api/plugin', False, {200}),
        ('/api/config', True, {200}),
        ('/api/plugin', True, {200}),
        ('/api/session', True, {401}),
        ('/api/files/ls?path=%2F', True, {401, 403}),
        ('/api/files/ls?path=%2F', False, {401, 403}),
    )
    failed = False
    for path, invalid_cookie, expected in cases:
        headers = {'X-Requested-With': 'XmlHttpRequest'}
        if args.host:
            headers['Host'] = args.host
        if invalid_cookie:
            headers['Cookie'] = 'auth=invalid-session-regression-fixture'
        request = urllib.request.Request(base + path, headers=headers)
        try:
            with client.open(request, timeout=8) as response:
                status = response.status
        except urllib.error.HTTPError as response:
            with response:
                status = response.code
        passed = status in expected
        failed |= not passed
        result = 'PASS' if passed else 'FAIL'
        print(f'{result} GET {path} (invalid cookie={invalid_cookie}): '
              f'HTTP {status}, expected {sorted(expected)}')
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
