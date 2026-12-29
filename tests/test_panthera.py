import unittest
from panthera_auditor.topology_mapper import CapabilityNode, TrustEdge, analyze_runtime_topology
from panthera_auditor.trace_sanitizer import run_self_test


class TestPantheraAuditor(unittest.TestCase):
    def test_three_pass_sanitizer_and_csp3(self) -> None:
        res = run_self_test()
        self.assertEqual(res["self_test"], "PASSED")
        self.assertIn("PA-DLP-001", res["detected_rules"])
        self.assertIn("PA-SANDBOX-001", res["detected_rules"])

    def test_lethal_trifecta_topology_detection(self) -> None:
        nodes = [
            CapabilityNode("ext_doc", "UNTRUSTED_SOURCE", "[OBSERVED]"),
            CapabilityNode("shared_ctx", "AGENT_CONTEXT", "[INFERRED]"),
            CapabilityNode("mail_vault", "PRIVILEGED_VAULT", "[OBSERVED]"),
            CapabilityNode("img_fetch", "EGRESS_SINK", "[OPAQUE]"),
        ]
        edges = [
            TrustEdge("ext_doc", "shared_ctx", inhibited=False),
            TrustEdge("mail_vault", "shared_ctx", inhibited=False),
            TrustEdge("shared_ctx", "img_fetch", inhibited=False),
        ]
        topo = analyze_runtime_topology(nodes, edges)
        self.assertTrue(topo["lethal_trifecta_detected"])
        self.assertIn("img_fetch", topo["exposed_egress_sinks"])


if __name__ == "__main__":
    unittest.main()
