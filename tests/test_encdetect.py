import pytest
import desktop.encdetect as mod

CASES = [
    ("enc_probe", (1,)),
    ("enc_savable_check", (1,)),
    ("enc_grapheme_wrap", (1,)),
    ("enc_external_change", (1,)),
    ("enc_chunk_load", (1,)),
    ("enc_atomic_write", (1,)),
    ("load_encdetect", (1,)),
    ("build_encdetect", (1,)),
    ("render_encdetect", (1,)),
    ("validate_encdetect", (1,)),
    ("metrics_encdetect", (1,)),
    ("audit_encdetect", (1,)),
    ("fallback_encdetect", (1,)),
    ("determinism_encdetect", (1,)),
    ("replay_encdetect", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
