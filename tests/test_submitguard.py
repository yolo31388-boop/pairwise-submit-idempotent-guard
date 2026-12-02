import pytest
import fullstack.submitguard as mod

CASES = [
    ("sbg_once_token", (1,)),
    ("sbg_idempotent_key", (1,)),
    ("sbg_back_intercept", (1,)),
    ("sbg_param_snapshot", (1,)),
    ("sbg_mutex_state", (1,)),
    ("sbg_hint_owner", (1,)),
    ("load_submitguard", (1,)),
    ("build_submitguard", (1,)),
    ("render_submitguard", (1,)),
    ("validate_submitguard", (1,)),
    ("metrics_submitguard", (1,)),
    ("audit_submitguard", (1,)),
    ("fallback_submitguard", (1,)),
    ("determinism_submitguard", (1,)),
    ("replay_submitguard", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
