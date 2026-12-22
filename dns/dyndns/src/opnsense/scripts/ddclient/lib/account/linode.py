"""
    Copyright (c) 2026 Sean
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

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
import ipaddress
import json
import syslog
import time
from email.utils import parsedate_to_datetime

import requests
from . import BaseAccount


class _HTTPError(Exception):
    pass


class _RateLimited(Exception):
    pass


class Linode(BaseAccount):
    """Linode DNS API v4.

    password: personal access token with domains:read_write.
    zone: domain name; hostnames: existing A/AAAA names, relative or fully
    qualified, with @ for the zone apex.
    """
    _priority = 65535
    _services = {'linode': 'api.linode.com'}
    _timeout = 15
    _recheck_interval = 3600
    _max_pages = 1000

    def __init__(self, account):
        super().__init__(account)
        self._retry_at = 0
        self._failed = False

    @staticmethod
    def known_services():
        return {'linode': 'Linode'}

    @staticmethod
    def match(account):
        return account.get('service') in Linode._services

    def _log(self, level, message):
        syslog.syslog(level, "Account %s %s" % (self.description, message))

    def _request(self, method, path, headers=None, **kwargs):
        response = requests.request(
            method,
            "https://api.linode.com/v4/%s" % path,
            headers={
                'User-Agent': 'OPNsense-dyndns',
                'Authorization': 'Bearer %s' % self.settings.get('password', ''),
                **(headers or {})
            },
            timeout=self._timeout,
            **kwargs
        )
        if response.status_code == 429:
            now = time.time()
            value = response.headers.get('Retry-After', '').strip()
            try:
                delay = int(value)
                if delay < 0:
                    raise ValueError
                self._retry_at = now + delay
            except (ValueError, TypeError):
                try:
                    date = parsedate_to_datetime(value)
                    if date is None or date.tzinfo is None:
                        raise ValueError
                    self._retry_at = max(now, date.timestamp())
                except (ValueError, TypeError, OverflowError):
                    self._retry_at = now + 60
            raise _RateLimited
        if not 200 <= response.status_code < 300:
            raise _HTTPError(response.status_code)
        return response

    def _records(self, domain_id):
        page, pages, result = 1, 1, []
        while page <= pages:
            payload = self._request(
                'GET', 'domains/%d/records' % domain_id, params={'page': page, 'page_size': 100}
            ).json()
            data = payload['data']
            pages = payload['pages']
            if not isinstance(data, list) or type(pages) is not int or not page <= pages <= self._max_pages:
                raise ValueError('invalid pagination')
            result.extend(data)
            page += 1
        return result

    @staticmethod
    def _relative_name(hostname, zone):
        hostname = hostname.strip().rstrip('.').lower()
        if hostname in ('@', zone):
            return ''
        return hostname[:-len(zone) - 1] if hostname.endswith('.' + zone) else hostname

    def execute(self):
        changed = super().execute()
        if not self.current_address:
            return False
        now = time.time()
        if now < self._retry_at:
            return False
        if not changed and not self._failed and now - self.mtime < self._recheck_interval:
            return False

        self._failed = True
        zone = (self.settings.get('zone') or '').strip().rstrip('.').lower()
        hostnames = [h for h in (self.settings.get('hostnames') or '').split(',') if h.strip()]
        token = self.settings.get('password') or ''
        if not zone or not hostnames or not token.strip():
            self._log(syslog.LOG_ERR, 'token, zone and hostname(s) are required')
            return False

        address = str(self.current_address)
        try:
            current = ipaddress.ip_address(address)
            record_type = 'AAAA' if current.version == 6 else 'A'
            domains = self._request(
                'GET', 'domains', headers={'X-Filter': json.dumps({'domain': zone})}
            ).json()['data']
            if not isinstance(domains, list) or len(domains) != 1 or domains[0]['domain'].strip().rstrip('.').lower() != zone:
                self._log(syslog.LOG_ERR, 'zone lookup did not return exactly the configured zone %s' % zone)
                return False
            domain_id = domains[0]['id']
            records = self._records(domain_id)

            success = True
            for hostname in hostnames:
                name = self._relative_name(hostname, zone)
                matches = [r for r in records if r['type'] == record_type and r['name'].lower() == name]
                if len(matches) != 1:
                    self._log(syslog.LOG_ERR, 'expected one %s record for %s, found %d' %
                              (record_type, hostname.strip(), len(matches)))
                    success = False
                    continue
                record = matches[0]
                try:
                    target = ipaddress.ip_address(record['target'])
                except ValueError:
                    target = None
                if target != current:
                    try:
                        self._request('PUT', 'domains/%d/records/%d' % (domain_id, record['id']),
                                      json={'target': address})
                        if self.is_verbose:
                            self._log(syslog.LOG_NOTICE, 'updated %s record for %s' %
                                      (record_type, hostname.strip()))
                    except _HTTPError as error:
                        self._log(syslog.LOG_ERR, 'update of %s record for %s failed: HTTP %s' %
                                  (record_type, hostname.strip(), error.args[0]))
                        success = False
                    except requests.exceptions.RequestException:
                        self._log(syslog.LOG_ERR, 'update of %s record for %s failed: network error' %
                                  (record_type, hostname.strip()))
                        success = False
        except _RateLimited:
            self._log(syslog.LOG_ERR, 'Linode rate limit reached; retrying in %.0f seconds' %
                      max(0, self._retry_at - time.time()))
            return False
        except _HTTPError as error:
            self._log(syslog.LOG_ERR, 'Linode DNS lookup failed: HTTP %s' % error.args[0])
            return False
        except requests.exceptions.RequestException:
            self._log(syslog.LOG_ERR, 'Linode DNS lookup failed: network error')
            return False
        except (ValueError, KeyError, TypeError, AttributeError):
            self._log(syslog.LOG_ERR, 'Linode DNS lookup failed: invalid response or address')
            return False

        if not success:
            return False
        self.update_state(address=self.current_address)
        self._failed = False
        return True
