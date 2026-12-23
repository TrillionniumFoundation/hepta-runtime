# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit v2 journal selection over the original keeper's unchanged policy.

Append after hia_worker_terminal_custody.py and before the manager extension.
Custody request/result/proof remain v1 because their fields and HIA wire are
unchanged. The ledger dependency closure and constructor are explicitly v2.
"""
_native_read_original_setup=setup
_NativeReadOriginalKeeper=Keeper
_NATIVE_READ_MODULES=('hepta.hia_loaded_source', 'hepta.hia_native_admission_io', 'hepta.hia_json_preflight_native', 'hepta.hia_installed_release_ledger_protocol', 'hepta.hia_installed_release_ledger_native', 'hepta.hia_installed_release_journal', 'hepta.hia_native_read_release_subject', 'hepta.hia_native_read_release_journal', 'hepta.hia_native_read_release_helper_ops')

def setup(sources):
    _native_read_original_setup(sources)
    require(core.REQUEST_SCHEMA=="hepta.hia.worker-release-terminal-request.v2"
        and core.RESULT_SCHEMA=="hepta.hia.worker-release-terminal-result.v2"
        and core.PROOF_SCHEMA=="hepta.hia.worker-release-terminal-proof.v2"
        and core.HELPER_CONFIG_SCHEMA=="hepta.hia.installed-release-ledger-helper-config.v2"
        and core.JOURNAL_MODULE=="hepta.hia_native_read_release_journal"
        and core.JOURNAL_CLASS=="NativeReadReleaseJournal"
        and tuple(core.MODULES)==_NATIVE_READ_MODULES,
        "native Read keeper requires its original explicit v2 dependency closure")

class Keeper(_NativeReadOriginalKeeper):
    @contextmanager
    def journal(self):
        with core.captured_sources(self.old,self.b,self.job.deadline) as (config,subject,image,modules,guard):
            lp=modules["hepta.hia_installed_release_ledger_protocol"]
            policy=modules["hepta.hia_installed_release_ledger_native"].NativeInstalledReleaseLedger(
                image,config["policy_image"]["sha256"],config["policy_source"]["sha256"])
            cls=modules["hepta.hia_native_read_release_journal"].NativeReadReleaseJournal
            with cls(config["journal_root"],subject,config["authority_sha256"],policy,create=False,
                     **core._journal_domain_arguments(config,subject)) as journal:
                guard()
                yield config,journal,lp,guard
                guard()
                self.check()
