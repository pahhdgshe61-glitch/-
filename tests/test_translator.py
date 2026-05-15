"""Tests for the deterministic decompile translator."""

from __future__ import annotations

from glitchhunter.decompile.translator import (
    collect_symbols,
    humanise_locals,
    infer_function_names,
    infer_global_names,
    simplify_casts,
    translate_text,
)

SAMPLE = """
void FUN_0040abcd(int param_1, int param_2)
{
  int iVar1;
  uint uVar2;
  char *pcVar3;
  char local_4[256];

  iVar1 = (int)(int)param_1;
  uVar2 = (uint)(uint)param_2;

  pcVar3 = (char *)strcmp(local_4, "login_failed");
  if (pcVar3 != (char *)0x0) {
    FUN_0040ef00();
    return;
  }

  FUN_0040bcde(iVar1, uVar2);
}

void FUN_0040ef00(void)
{
  printf("Error");
}
"""


def test_collect_symbols_finds_everything() -> None:
    symbols = collect_symbols(SAMPLE)
    assert "FUN_0040abcd" in symbols["functions"]
    assert "FUN_0040ef00" in symbols["functions"]
    assert "local_4" in symbols["locals"]
    assert "param_1" in symbols["params"]
    assert "iVar1" in symbols["vars"]
    assert "uVar2" in symbols["vars"]
    assert "pcVar3" in symbols["vars"]


def test_infer_function_names_picks_semantic_seed() -> None:
    mapping = infer_function_names(SAMPLE)
    # Function calling strcmp + login string should be renamed compare_strings_*
    name = mapping["FUN_0040abcd"]
    assert name.startswith(("compare_strings", "handle_", "do_auth")), name
    # Function calling printf should be renamed print_string_*
    name2 = mapping["FUN_0040ef00"]
    assert name2.startswith(("print_string", "handle_", "fn_")), name2


def test_simplify_casts_drops_doubles() -> None:
    text, removed = simplify_casts("x = (int)(int)y; z = (uint)(uint)w;")
    assert removed >= 2
    assert "(int)(int)" not in text
    assert "(uint)(uint)" not in text


def test_simplify_casts_drops_undefined_casts() -> None:
    text, _ = simplify_casts("foo = (undefined4)0x1234;")
    assert "(undefined4)" not in text


def test_humanise_locals_renames_typed_vars() -> None:
    out, renames = humanise_locals(
        "int iVar1; uint uVar2; char *pcVar3; char local_4[64];"
    )
    assert "iVar1" not in out
    assert "uVar2" not in out
    assert "pcVar3" not in out
    assert "local_4" not in out
    assert any(v.startswith("i") for v in renames.values())
    assert any(v.startswith("u") for v in renames.values())
    assert any(v.startswith("ptr") for v in renames.values())


def test_translate_text_emits_header() -> None:
    out, _ = translate_text(SAMPLE)
    assert "GlitchHunter deterministic translation" in out
    assert "renamed functions" in out


def test_translate_text_preserves_string_literals() -> None:
    out, _ = translate_text(SAMPLE)
    assert '"login_failed"' in out
    assert '"Error"' in out


def test_translate_text_preserves_numbers() -> None:
    text = "FUN_0040aabb(0x1234, 0xff, 999);"
    out, _ = translate_text(text)
    assert "0x1234" in out
    assert "0xff" in out
    assert "999" in out


def test_translate_text_empty_input_is_safe() -> None:
    out, report = translate_text("")
    assert out == ""
    assert report.renamed_functions == {}


def test_infer_global_names_renames_DAT_xxxx() -> None:
    text = "int *p = (int *)&DAT_00400100; uint q = *(uint *)PTR_00500200;"
    mapping = infer_global_names(text)
    assert "DAT_00400100" in mapping
    assert "PTR_00500200" in mapping
    new_dat = mapping["DAT_00400100"]
    assert new_dat.startswith("g_dat_") or new_dat.startswith("g_DAT_")


def test_function_name_collisions_are_disambiguated() -> None:
    text = (
        "void FUN_00401111(void) { printf(\"foo\"); }\n"
        "void FUN_00402222(void) { printf(\"bar\"); }\n"
        "void FUN_00403333(void) { printf(\"baz\"); }\n"
    )
    mapping = infer_function_names(text)
    names = list(mapping.values())
    assert len(set(names)) == len(names), f"duplicates: {names}"


def test_translate_idempotent_on_already_translated_text() -> None:
    out1, _ = translate_text(SAMPLE)
    out2, _ = translate_text(out1)
    # Second pass should not crash and not re-rename existing identifiers wildly.
    assert "GlitchHunter deterministic translation" in out2
