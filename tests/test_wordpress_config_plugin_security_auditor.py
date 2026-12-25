from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "wordpress_config_plugin_security_auditor.py"


def test_audits_wp_config_and_plugin_redacted(tmp_path: Path) -> None:
    secret_db = "RealWpDbPassword999"
    (tmp_path / "wp-config.php").write_text(
        f"<?php define('WP_DEBUG', true); define('DB_PASSWORD', '{secret_db}'); $table_prefix = 'wp_'; ?>\n",
        encoding="utf-8",
    )
    (tmp_path / "plugin.php").write_text(
        "<?php add_action('wp_ajax_nopriv_do', 'fn'); $wpdb->query(\"SELECT * FROM t WHERE x=$id\"); register_rest_route('a', 'b', ['permission_callback' => '__return_true']); ?>\n",
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_db not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "WP-DEBUG-TRUE",
        "WP-FILE-EDIT-ALLOWED",
        "WP-DEFAULT-TABLE-PREFIX",
        "WP-HARDCODED-DB-PASSWORD",
        "WP-SQL-NO-PREPARE",
        "WP-REST-OPEN-PERMISSION",
        "WP-AJAX-NOPRIV-NO-NONCE",
    }.issubset(ids)
