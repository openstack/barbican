# Copyright 2026 Red Hat, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import io
from unittest import mock

from cryptography import fernet

from barbican.cmd import simple_crypto as simple_crypto_cmd
from barbican.tests import utils


class WhenTestingSimpleCryptoKEKRewrap(utils.BaseTestCase):

    def _rewrapper(self, master_keys):
        conf = mock.Mock()
        conf.database.connection = 'sqlite://'
        conf.simple_crypto_plugin.kek = master_keys
        conf.simple_crypto_plugin.plugin_name = 'Software Only Crypto'
        return simple_crypto_cmd.SimpleCryptoKEKRewrap(conf)

    def _kek(self, plugin_meta):
        kek = mock.Mock()
        kek.kek_label = 'test-kek'
        kek.plugin_meta = plugin_meta
        return kek

    @staticmethod
    def _rotate_requiring_bytes(token):
        if not isinstance(token, bytes):
            raise TypeError('token must be bytes')
        return b'rotated-token'

    def test_dry_run_encodes_str_plugin_meta_before_rotate(self):
        mkek = fernet.Fernet.generate_key().decode()
        encrypted = fernet.Fernet(mkek).encrypt(b'pkey').decode()
        self.assertIsInstance(encrypted, str)
        rewrapper = self._rewrapper([mkek])
        rewrapper.dry_run = True
        kek = self._kek(encrypted)
        with mock.patch(
                'barbican.cmd.simple_crypto.fernet.MultiFernet') as multi:
            multi.return_value.rotate.side_effect = (
                self._rotate_requiring_bytes)
            rewrapper.rewrap_kek(mock.sentinel.project, kek)
        token = multi.return_value.rotate.call_args[0][0]
        self.assertIsInstance(token, bytes)
        self.assertEqual(encrypted, kek.plugin_meta)

    def test_live_run_encodes_str_plugin_meta_before_rotate(self):
        mkek = fernet.Fernet.generate_key().decode()
        encrypted = fernet.Fernet(mkek).encrypt(b'pkey').decode()
        self.assertIsInstance(encrypted, str)
        rewrapper = self._rewrapper([mkek])
        rewrapper.dry_run = False
        kek = self._kek(encrypted)
        with mock.patch(
                'barbican.cmd.simple_crypto.fernet.MultiFernet') as multi:
            multi.return_value.rotate.side_effect = (
                self._rotate_requiring_bytes)
            rewrapper.rewrap_kek(mock.sentinel.project, kek)
        token = multi.return_value.rotate.call_args[0][0]
        self.assertIsInstance(token, bytes)
        self.assertEqual(b'rotated-token', kek.plugin_meta)

    def test_dry_run_rotates_in_memory_without_writing(self):
        mkek = fernet.Fernet.generate_key().decode()
        encrypted = fernet.Fernet(mkek).encrypt(b'pkey')
        rewrapper = self._rewrapper([mkek])
        rewrapper.dry_run = True
        kek = self._kek(encrypted)
        stdout = io.StringIO()
        with mock.patch('sys.stdout', stdout):
            rewrapper.rewrap_kek(mock.sentinel.project, kek)
        self.assertIn('Would have rotated PKEK test-kek',
                      stdout.getvalue())
        self.assertEqual(encrypted, kek.plugin_meta)

    def test_dry_run_raises_on_invalid_pkek(self):
        mkek = fernet.Fernet.generate_key().decode()
        rewrapper = self._rewrapper([mkek])
        rewrapper.dry_run = True
        kek = self._kek(b'not-a-fernet-token')
        self.assertRaises(
            fernet.InvalidToken,
            rewrapper.rewrap_kek, mock.sentinel.project, kek)
        self.assertEqual(b'not-a-fernet-token', kek.plugin_meta)

    def test_live_run_rotates_and_writes(self):
        mkek = fernet.Fernet.generate_key().decode()
        encrypted = fernet.Fernet(mkek).encrypt(b'pkey')
        rewrapper = self._rewrapper([mkek])
        rewrapper.dry_run = False
        kek = self._kek(encrypted)
        rewrapper.rewrap_kek(mock.sentinel.project, kek)
        self.assertNotEqual(encrypted, kek.plugin_meta)
        self.assertEqual(b'pkey',
                         fernet.Fernet(mkek).decrypt(kek.plugin_meta))
