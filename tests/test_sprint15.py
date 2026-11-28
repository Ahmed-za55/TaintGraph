"""Tests for Sprint 15: Real @relate/relate-wasm In-Browser Cypher Engine."""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
from pathlib import Path

from taintgraph.store import TaintStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = PROJECT_ROOT / "web"
INDEX_HTML = WEB_DIR / "index.html"
WASM_DIR = WEB_DIR / "vendor" / "relate-wasm"


def test_web_cypher_seeds_load_cleanly_into_relate(tmp_path: Path) -> None:
    for name in ("demo_incident.cypher", "covert_exfil.cypher", "fleet_forensics.cypher"):
        cypher_file = WEB_DIR / name
        assert cypher_file.is_file(), f"Missing {cypher_file}"
        script = cypher_file.read_text(encoding="utf-8")
        stmts = [
            s.strip()
            for s in script.split(";\n")
            if s.strip() and not s.strip().startswith("//")
        ]
        db_path = tmp_path / f"{name}.rl"
        with TaintStore(db_path) as store:
            for s in stmts:
                clean = "\n".join(
                    ln for ln in s.splitlines() if not ln.strip().startswith("//")
                ).strip()
                if clean:
                    store.conn.execute(clean)
            store.conn.commit()
            cnt = store.execute("MATCH (n) RETURN count(n) AS cnt")[0]["cnt"]
            assert cnt > 0


def test_vendored_relate_wasm_executes_demo_cypher_in_node() -> None:
    assert (WASM_DIR / "relate.js").is_file()
    assert (WASM_DIR / "relate_bg.wasm").is_file()

    node_script = """
    import fs from 'node:fs';
    import { initSync, RelateDb } from './web/vendor/relate-wasm/relate.js';
    initSync({ module: fs.readFileSync('./web/vendor/relate-wasm/relate_bg.wasm') });
    const db = new RelateDb();
    const envs = db.executeScript(fs.readFileSync('./web/demo_incident.cypher', 'utf8'), null);
    const errs = envs.map(e => JSON.parse(e)).filter(e => e.error);
    if (errs.length) throw new Error(JSON.stringify(errs));
    const res = JSON.parse(db.execute('MATCH (a:Agent) RETURN count(a) AS cnt', null));
    if (res.rows[0].cnt !== 2) throw new Error('Expected 2 agents');
    db.free();
    """
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_web_index_wasm_tier_and_js_syntax() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "RELATE WASM (IN-BROWSER)" in html
    assert "./vendor/relate-wasm/relate.js" in html
    assert "validateClientCypher" in html
    assert "STATIC SNAPSHOT" in html

    m = re.search(r"<script>([\s\S]*)</script>", html)
    assert m is not None
    tmp_js = pathlib.Path(tempfile.gettempdir()) / "tg_sprint15_check.js"
    tmp_js.write_text(m.group(1), encoding="utf-8")
    res = subprocess.run(["node", "--check", str(tmp_js)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
