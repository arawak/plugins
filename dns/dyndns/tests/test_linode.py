"""
Copyright (c) 2026 Sean
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
"""
import json
import unittest
from email.utils import formatdate
from unittest.mock import patch

import requests

from lib.account.linode import Linode


def record(identifier, name, target, kind='A', ttl=300):
    return {'id': identifier, 'name': name, 'type': kind, 'target': target, 'ttl_sec': ttl}


def response(payload, status=200, headers=None):
    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(payload).encode()
    result.headers.update(headers or {})
    return result


class LinodeTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.address = '192.0.2.10'
        self.zones = [{'id': 123, 'domain': 'example.com'}]
        self.pages = [[]]
        self.calls = []
        self.failure = None
        for target, replacement in (
            ('lib.account.checkip', lambda **kwargs: self.address),
            ('time.time', lambda: self.now),
            ('requests.request', self.request),
            ('syslog.syslog', None),
        ):
            mocked = patch(target, side_effect=replacement) if replacement else patch(target)
            value = mocked.start()
            self.addCleanup(mocked.stop)
            if target == 'syslog.syslog':
                self.logs = value

    def account(self, hostnames='@', password='secret-token'):
        return Linode({'id': 'test', 'service': 'linode', 'zone': 'example.com',
                       'hostnames': hostnames, 'password': password})

    def request(self, method, url, **kwargs):
        self.assertTrue(kwargs['headers'].get('Authorization') == 'Bearer secret-token')
        self.calls.append((method, url, kwargs))
        if self.failure:
            result = self.failure(method, url, kwargs)
            if result is not None:
                return result
        if method == 'GET' and url.endswith('/domains'):
            self.assertEqual(json.loads(kwargs['headers']['X-Filter']), {'domain': 'example.com'})
            return response({'data': self.zones, 'page': 1, 'pages': 1, 'results': len(self.zones)})
        if method == 'GET' and url.endswith('/domains/123/records'):
            page = kwargs.get('params', {}).get('page', 1)
            return response({'data': self.pages[page - 1], 'page': page,
                             'pages': len(self.pages), 'results': sum(map(len, self.pages))})
        if method == 'PUT':
            identifier = int(url.rsplit('/', 1)[1])
            for page in self.pages:
                for item in page:
                    if item['id'] == identifier:
                        self.assertEqual(url, 'https://api.linode.com/v4/domains/123/records/%d' % identifier)
                        payload = kwargs['json']
                        if 'name' in payload:
                            self.assertEqual(payload['name'], item['name'])
                        if 'ttl_sec' in payload:
                            self.assertEqual(payload['ttl_sec'], item['ttl_sec'])
                        item.update(payload)
                        return response(item)
        self.fail('Unexpected request: %s %s' % (method, url))

    def puts(self):
        return [call for call in self.calls if call[0] == 'PUT']

    def test_paginated_apex_wildcard_and_multiple_names(self):
        self.pages = [[record(1, '', '192.0.2.1', ttl=600),
                       record(2, '*', '192.0.2.2', ttl=3600)],
                      [record(3, 'www', '192.0.2.10'),
                       record(4, 'static', '192.0.2.20')]]
        account = self.account('example.com, *.example.com., www')
        self.assertTrue(account.execute())
        self.assertEqual([c[1].rsplit('/', 1)[1] for c in self.puts()], ['1', '2'])
        self.assertEqual([c[2]['json']['target'] for c in self.puts()], ['192.0.2.10'] * 2)
        self.assertEqual(self.pages[1][1]['target'], '192.0.2.20')
        self.assertEqual([self.pages[0][0]['ttl_sec'], self.pages[0][1]['ttl_sec']], [600, 3600])
        self.calls.clear()
        account.execute()
        self.assertEqual(self.calls, [])

    def test_ipv6_equivalence_and_change(self):
        self.address = '2001:db8::1'
        self.pages = [[record(1, '', '2001:0db8:0:0:0:0:0:1', 'AAAA'),
                       record(2, 'www', '2001:db8::2', 'AAAA'),
                       record(3, 'www', '192.0.2.8')]]
        self.assertTrue(self.account('@,www.example.com').execute())
        self.assertEqual(len(self.puts()), 1)
        self.assertTrue(self.puts()[0][1].endswith('/records/2'))
        self.assertEqual(self.puts()[0][2]['json']['target'], '2001:db8::1')

    def test_missing_token_makes_no_request(self):
        for token in ('', '   '):
            with self.subTest(token=token):
                self.assertFalse(self.account(password=token).execute())
                self.assertEqual(self.calls, [])

    def test_invalid_zones_and_records_do_not_mark_success(self):
        for zones in ([], [{'id': 123, 'domain': 'other.example'}],
                      [{'id': 123, 'domain': 'example.com'}, {'id': 124, 'domain': 'other.example'}],
                      [{'id': 123, 'domain': 'example.com'}, {'id': 124, 'domain': 'example.com'}]):
            with self.subTest(zones=zones):
                self.zones, self.calls = zones, []
                account = self.account()
                self.assertFalse(account.execute())
                self.assertFalse(self.puts())
                self.assertNotIn('ip', account.state)
        self.zones = [{'id': 123, 'domain': 'example.com'}]
        for records in ([], [record(1, '', '192.0.2.1'), record(2, '', '192.0.2.2')]):
            with self.subTest(records=records):
                self.pages, self.calls = [records], []
                account = self.account()
                self.assertFalse(account.execute())
                self.assertFalse(self.puts())
                self.assertNotIn('ip', account.state)

        self.pages, self.calls = [[record(1, 'www', '192.0.2.1')]], []
        account = self.account('missing,www')
        self.assertFalse(account.execute())
        self.assertEqual([call[1].rsplit('/', 1)[1] for call in self.puts()], ['1'])
        self.assertEqual(self.pages[0][0]['target'], '192.0.2.10')
        self.assertNotIn('ip', account.state)

    def test_exception_and_response_body_are_redacted(self):
        for failure in (requests.ConnectionError('secret-token private-api-body'),
                        response({'error': 'secret-token private-api-body'}, 500)):
            with self.subTest(failure=type(failure)):
                def fail(*args):
                    if isinstance(failure, Exception):
                        raise failure
                    return failure
                self.failure = fail
                self.logs.reset_mock()
                self.assertFalse(self.account().execute())
                messages = str(self.logs.call_args_list)
                self.assertNotIn('secret-token', messages)
                self.assertNotIn('private-api-body', messages)
                if not isinstance(failure, Exception):
                    self.assertIn('500', messages)

    def test_rate_limit_seconds_and_http_date(self):
        for value in ('120', formatdate(self.now + 120, usegmt=True), None, 'invalid'):
            with self.subTest(value=value):
                self.calls = []
                self.pages = [[record(1, '', '192.0.2.1')]]
                headers = {} if value is None else {'Retry-After': value}
                self.failure = lambda *args: response({'errors': []}, 429, headers)
                account = self.account()
                self.assertFalse(account.execute())
                count = len(self.calls)
                self.failure = None
                delay = 120 if value not in (None, 'invalid') else 60
                self.now += delay - 1
                account.execute()
                self.assertEqual(len(self.calls), count)
                self.now += 1
                self.assertTrue(account.execute())
                self.assertGreater(len(self.calls), count)
                self.now = 1700000000

    def test_rate_limit_stops_remaining_updates(self):
        self.pages = [[record(1, '', '192.0.2.1'), record(2, 'www', '192.0.2.1')]]
        self.failure = lambda method, url, kwargs: (
            response({'errors': []}, 429, {'Retry-After': '60'}) if method == 'PUT' else None
        )
        account = self.account('@,www')
        self.assertFalse(account.execute())
        self.assertEqual(len(self.puts()), 1)
        count = len(self.calls)
        account.execute()
        self.assertEqual(len(self.calls), count)
        self.failure = None
        self.now += 60
        self.assertTrue(account.execute())
        self.assertEqual([item['target'] for item in self.pages[0]], ['192.0.2.10'] * 2)

    def test_same_ip_rechecks_after_hour_and_repairs_drift(self):
        self.pages = [[record(1, '', '192.0.2.1')]]
        account = self.account()
        self.assertTrue(account.execute())
        self.pages[0][0]['target'] = '192.0.2.99'
        self.calls.clear()
        self.now += 3599
        account.execute()
        self.assertEqual(self.calls, [])
        self.now += 1
        self.assertTrue(account.execute())
        self.assertEqual(self.pages[0][0]['target'], '192.0.2.10')
        self.assertEqual(len(self.puts()), 1)

    def test_partial_failure_retries_even_when_address_reverts(self):
        self.pages = [[record(1, '', '192.0.2.1'), record(2, 'www', '192.0.2.1')]]
        account = self.account('@,www')
        self.assertTrue(account.execute())
        previous_state = dict(account.state)
        self.address = '192.0.2.20'
        self.failure = lambda method, url, kwargs: response({'errors': []}, 500) if method == 'PUT' and url.endswith('/2') else None
        self.assertFalse(account.execute())
        self.assertEqual(account.state, previous_state)
        self.assertEqual(self.pages[0][0]['target'], '192.0.2.20')
        self.failure = None
        self.address = '192.0.2.10'
        self.assertTrue(account.execute())
        self.assertEqual([item['target'] for item in self.pages[0]], ['192.0.2.10'] * 2)


if __name__ == '__main__':
    unittest.main()
