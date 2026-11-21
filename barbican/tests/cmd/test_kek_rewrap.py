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
from unittest import mock

from cryptography import fernet
import fixtures
from oslo_config import cfg
from oslo_db import options as db_options

from barbican.cmd import pkcs11_kek_rewrap
from barbican.cmd import simple_crypto
from barbican.model import models
from barbican.plugin.crypto import simple_crypto as simple_crypto_plugin
from barbican.tests import utils


class WhenRewrappingSimpleCryptoKEKs(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.old_key = fernet.Fernet.generate_key()
        self.new_key = fernet.Fernet.generate_key()

        conf = cfg.ConfigOpts()
        db_options.set_defaults(conf, connection='sqlite://')
        conf.register_opts(
            simple_crypto_plugin.simple_crypto_plugin_opts,
            group=simple_crypto_plugin.simple_crypto_plugin_group)
        conf.set_override(
            'kek', [self.new_key.decode(), self.old_key.decode()],
            'simple_crypto_plugin')

        self.rewrapper = simple_crypto.SimpleCryptoKEKRewrap(conf)
        self.addCleanup(self.rewrapper.db_engine.dispose)
        self.addCleanup(self.rewrapper.db_session.close)
        models.BASE.metadata.create_all(self.rewrapper.db_engine)

    def _create_keks(self, master_keys):
        with self.rewrapper.db_session.begin() as transaction:
            project = models.Project()
            project.external_id = self.external_project_id
            transaction.session.add(project)
            transaction.session.flush()
            for index, master_key in enumerate(master_keys):
                kek = models.KEKDatum()
                kek.plugin_name = self.rewrapper.plugin_name
                kek.kek_label = 'kek-{}'.format(index)
                kek.project_id = project.id
                kek.plugin_meta = fernet.Fernet(master_key).encrypt(
                    fernet.Fernet.generate_key()).decode()
                transaction.session.add(kek)

    def _labels_wrapped_with_new_key(self):
        new_master_key = fernet.Fernet(self.new_key)
        labels = []
        with self.rewrapper.db_session.begin() as transaction:
            for kek in transaction.session.query(models.KEKDatum):
                try:
                    new_master_key.decrypt(kek.plugin_meta)
                except fernet.InvalidToken:
                    continue
                labels.append(kek.kek_label)
        return sorted(labels)

    def test_should_return_zero_when_all_keks_are_rewrapped(self):
        self._create_keks([self.old_key, self.old_key])

        failures = self.rewrapper.execute(dry_run=False)

        self.assertEqual(0, failures)
        self.assertEqual(['kek-0', 'kek-1'],
                         self._labels_wrapped_with_new_key())

    def test_should_count_failed_keks_and_rewrap_the_rest(self):
        unknown_key = fernet.Fernet.generate_key()
        self._create_keks([self.old_key, unknown_key, self.old_key])

        with mock.patch('traceback.print_exc') as mock_print_exc:
            failures = self.rewrapper.execute(dry_run=False)

        self.assertEqual(1, failures)
        mock_print_exc.assert_called_once_with()
        self.assertEqual(['kek-0', 'kek-2'],
                         self._labels_wrapped_with_new_key())

    def test_should_not_rewrap_in_dry_run(self):
        self._create_keks([self.old_key])

        failures = self.rewrapper.execute(dry_run=True)

        self.assertEqual(0, failures)
        self.assertEqual([], self._labels_wrapped_with_new_key())


class WhenInvokingPKCS11KEKRewrapCommand(utils.BaseTestCase):

    def setUp(self):
        super().setUp()
        self.useFixture(fixtures.MonkeyPatch(
            'sys.argv', ['pkcs11-kek-rewrap']))
        patcher = mock.patch.object(pkcs11_kek_rewrap, 'KekRewrap')
        self.rewrapper = patcher.start().return_value
        self.addCleanup(patcher.stop)

    def test_should_return_zero_when_all_keks_are_rewrapped(self):
        self.rewrapper.execute.return_value = 0

        self.assertEqual(0, pkcs11_kek_rewrap.main())
        self.rewrapper.execute.assert_called_once_with(False)
        self.rewrapper.pkcs11.return_session.assert_called_once_with(
            self.rewrapper.hsm_session)

    def test_should_return_one_when_keks_failed(self):
        self.rewrapper.execute.return_value = 2

        self.assertEqual(1, pkcs11_kek_rewrap.main())
        self.rewrapper.pkcs11.return_session.assert_called_once_with(
            self.rewrapper.hsm_session)
