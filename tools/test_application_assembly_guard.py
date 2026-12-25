#!/usr/bin/env python3
"""Positive and mutation checks for constructor ownership classification."""

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from application_assembly_guard import (
    ASSEMBLY, SERVER, GuardError, check_assembly, production_owners, repository_sources,
)


class ApplicationAssemblyGuardTests(unittest.TestCase):
    def setUp(self):
        self.sources = {
            "src/assembly.rs": "fn make() { OpenMyBotApplication::new(store) }",
            "src/host.rs": "#[cfg(test)]\nmod tests;",
            "src/host/tests.rs": "fn fixture() { OpenMyBotApplication::new(fake) }",
        }

    def test_current_repository_has_one_production_owner(self):
        root = Path(__file__).resolve().parent.parent
        sources = repository_sources(root)
        check_assembly(sources[SERVER], sources[ASSEMBLY])
        self.assertEqual(production_owners(sources), {"crates/openmybot-infra/src/application_assembly.rs"})

    def test_explicit_test_module_is_excluded(self):
        self.assertEqual(production_owners(self.sources), {"src/assembly.rs"})

    def test_cfg_all_with_test_is_excluded_but_cfg_any_is_not(self):
        for attribute in [
            '#[cfg(all(test, feature = "desktop-local-runtime", target_os = "macos"))]',
            '#[cfg(all(feature = "desktop-local-runtime", test))]',
        ]:
            self.sources["src/host.rs"] = attribute + "\nmod tests;"
            self.assertEqual(production_owners(self.sources), {"src/assembly.rs"})
        for attribute in [
            '#[cfg(any(test, feature = "desktop-local-runtime"))]',
            '#[cfg(all(feature = "desktop-local-runtime", not(test)))]',
            '#[cfg(all(feature = "desktop-local-runtime", any(test, target_os = "macos")))]',
        ]:
            self.sources["src/host.rs"] = attribute + "\nmod tests;"
            self.assertIn("src/host/tests.rs", production_owners(self.sources))

    def test_filename_alone_does_not_exclude_constructor(self):
        self.sources["src/host.rs"] = "mod tests;"
        self.assertIn("src/host/tests.rs", production_owners(self.sources))
        del self.sources["src/host.rs"]
        self.assertIn("src/host/tests.rs", production_owners(self.sources))

    def test_inline_test_module_does_not_hide_later_production(self):
        self.sources["src/inline.rs"] = """
#[cfg(test)] mod tests { fn fake() { OpenMyBotApplication::new(fake) } }
fn actual() { OpenMyBotApplication::new(store) }
"""
        self.assertIn("src/inline.rs", production_owners(self.sources))
        self.sources["src/inline.rs"] = self.sources["src/inline.rs"].split("fn actual")[0]
        self.assertNotIn("src/inline.rs", production_owners(self.sources))

    def test_comments_and_strings_do_not_grant_test_exclusion(self):
        for annotation in ["// #[cfg(test)]", 'const NOTE: &str = "#[cfg(test)]";']:
            self.sources["src/host.rs"] = annotation + "\nmod tests;"
            self.assertIn("src/host/tests.rs", production_owners(self.sources))
        self.sources["src/extra.rs"] = '// OpenMyBotApplication::new(fake)\nconst X: &str = "OpenMyBotApplication::new(fake)";'
        self.assertNotIn("src/extra.rs", production_owners(self.sources))

    def test_path_attribute_and_production_alias_are_both_accounted(self):
        self.sources["src/host.rs"] = '#[cfg(test)]\n#[path = "host/tests.rs"]\nmod tests;'
        self.assertEqual(production_owners(self.sources), {"src/assembly.rs"})
        self.sources["src/other.rs"] = '#[path = "host/tests.rs"]\nmod actual;'
        self.assertIn("src/host/tests.rs", production_owners(self.sources))

    def test_production_include_cancels_test_exclusion(self):
        self.sources["src/other.rs"] = 'include!("host/tests.rs");'
        self.assertIn("src/host/tests.rs", production_owners(self.sources))

    def test_computed_include_is_not_silently_ignored(self):
        self.sources["src/other.rs"] = 'include!(concat!("host", "/tests.rs"));'
        with self.assertRaises(GuardError):
            production_owners(self.sources)

    def test_nested_test_files_are_excluded_but_production_reference_wins(self):
        self.sources["src/host/tests.rs"] += "\nmod helper;"
        self.sources["src/host/tests/helper.rs"] = "fn fixture() { OpenMyBotApplication::new(fake) }"
        self.assertEqual(production_owners(self.sources), {"src/assembly.rs"})
        self.sources["src/other.rs"] = '#[path = "host/tests/helper.rs"]\nmod actual;'
        self.assertIn("src/host/tests/helper.rs", production_owners(self.sources))

    def test_real_extra_constructor_remains_rejected_by_owner_set(self):
        self.sources["src/product.rs"] = "fn make() { OpenMyBotApplication :: new(store) }"
        self.assertEqual(production_owners(self.sources), {"src/assembly.rs", "src/product.rs"})


class AssemblyFlowTests(unittest.TestCase):
    """Syntax-only fixtures: no database, listener, or application is created."""

    server = """
        use openmybot_infra::application_assembly::{
            PostgresApplicationAssemblyInput, assemble_postgres_server_application,
        };
        #[tokio::main]
        async fn main() {
            let application_assembly =
                assemble_postgres_server_application(PostgresApplicationAssemblyInput {
                    pool: pool.clone(), deployment: deployment.clone(), tenant: tenant.clone(),
                    delegation_authority: None,
                }).await?;
        }
    """
    assembly = """
        pub async fn assemble_postgres_application(input: PostgresApplicationAssemblyInput) {
            assemble_with_automation(input, None, None).await
        }
        pub async fn assemble_postgres_desktop_application(
            input: PostgresApplicationAssemblyInput,
            sdk_gateway: Option<DesktopSdkGatewayAssemblyInput>,
        ) {
            assemble_with_automation(input, None, sdk_gateway).await
        }
        pub async fn assemble_postgres_server_application(input: PostgresApplicationAssemblyInput) {
            if input.delegation_authority.is_some() {
                return Err(fail("server_automation_authority"));
            }
            let authority = crate::automation::PostgresAutomationAuthority::new(
                input.pool.clone(), input.deployment.clone(), input.tenant.clone(),
            );
            assemble_with_automation(input, Some(authority), None).await
        }
        async fn assemble_with_automation(
            input: PostgresApplicationAssemblyInput,
            automation_authority: Option<crate::automation::PostgresAutomationAuthority>,
            sdk_gateway: Option<DesktopSdkGatewayAssemblyInput>,
        ) {
            let automation_enabled = automation_authority.is_some();
            let delegation_authority = automation_authority
                .map(|authority| Arc::new(authority) as Arc<dyn openmybot_application::DelegationAuthority>)
                .or(delegation_authority);
            let application = OpenMyBotApplication::new(channels);
            let application: Arc<dyn ApplicationService> = Arc::new(application);
        }
    """

    def test_real_calls_survive_layout_comments_and_test_modules(self):
        note = '''
            // assemble_postgres_application(input)
            #[cfg(test)] mod examples { fn sample() { OpenMyBotApplication::new(example); } }
        '''
        check_assembly(self.server + note, self.assembly + note)

    def test_server_requires_exactly_one_scoped_call_in_main(self):
        entry = "assemble_postgres_server_application"
        for server in (
            self.server.replace(entry, "assemble_postgres_application"),
            self.server.replace(entry, "assemble_postgres_desktop_application"),
            self.server + "fn extra() { assemble_postgres_application(input); }",
            self.server + "fn extra() { assemble_postgres_desktop_application(input, None); }",
            self.server + f"fn extra() {{ {entry}(input); }}",
            self.server.replace(entry + "(", "other(") + f'const NOTE: &str = "{entry}("; // {entry}(',
            self.server.replace(entry + "(", "other(") + f"#[cfg(test)] mod tests {{ fn t() {{ {entry}(i); }} }}",
            self.server.replace("fn main()", "fn example()"),
            self.server.replace(".await?", ".await"),
        ):
            with self.subTest(server=server), self.assertRaises(GuardError):
                check_assembly(server, self.assembly)

    def test_server_owns_scope_and_never_injects_delegation(self):
        for field in ("pool", "deployment", "tenant", "delegation_authority"):
            with self.subTest(field=field), self.assertRaisesRegex(GuardError, "assembly input drift"):
                check_assembly(self.server.replace(field + ":", "other:"), self.assembly)
        with self.assertRaisesRegex(GuardError, "delegation_authority"):
            check_assembly(self.server.replace("None", "Some(other)"), self.assembly)

    def test_wrappers_preserve_distinct_authority_contracts(self):
        for original, changed in (
            ("input, None, None", "input, Some(authority), None"),
            ("input, None, sdk_gateway", "input, Some(authority), sdk_gateway"),
            ("input.delegation_authority.is_some()", "false"),
            ("input.pool.clone()", "other.clone()"),
            ("input.deployment.clone()", "other.clone()"),
            ("input.tenant.clone()", "other.clone()"),
            ("Some(authority), None", "None, None"),
            ("Some(authority), None", "Some(authority), Some(sdk)"),
            ("assemble_with_automation(input, Some(authority), None).await", "other(input).await"),
            ("async fn assemble_with_automation", "pub async fn assemble_with_automation"),
            ("automation_authority.is_some()", "false"),
        ):
            with self.subTest(original=original), self.assertRaises(GuardError):
                check_assembly(self.server, self.assembly.replace(original, changed))
        with self.assertRaisesRegex(GuardError, "shared assembly reference"):
            check_assembly(self.server, self.assembly + "fn other() { assemble_with_automation(i, None, None); }")

    def test_same_owner_duplicate_or_missing_constructor_and_erasure_fail(self):
        for step in (
            "let application = OpenMyBotApplication::new(channels);",
            "let application: Arc<dyn ApplicationService> = Arc::new(application);",
        ):
            for replacement in ("", step + " " + step):
                with self.subTest(step=step, replacement=replacement), self.assertRaises(GuardError):
                    check_assembly(self.server, self.assembly.replace(step, replacement))
            moved = self.assembly.replace(step, "") + f"fn unrelated() {{ {step} }}"
            with self.assertRaises(GuardError):
                check_assembly(self.server, moved)


if __name__ == "__main__":
    unittest.main()
