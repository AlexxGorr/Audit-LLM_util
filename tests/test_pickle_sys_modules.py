def test_sys_modules_setitem_major():
    """P0-3: SETITEM на sys.modules (clean value) → sys_modules_override major."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.CLEAN, sink_kind="SETITEM",
        module_attr="sys.modules",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    codes = {f.code for f in findings}
    assert "sys_modules_override" in codes, findings
    assert any(f.severity == "major" for f in findings if f.code == "sys_modules_override")