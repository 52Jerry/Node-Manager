"""Exercise the inline status page script through its normal refresh buttons."""
from pathlib import Path
import shutil
import subprocess

import pytest


def test_status_cards_and_node_list_distinguish_stale_and_unavailable_metrics():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js unavailable")
    page = Path(__file__).resolve().parents[1] / "node-manager/static/index.html"
    script = r"""
    const assert = require('node:assert/strict');
    const fs = require('node:fs');
    const vm = require('node:vm');
    const page = fs.readFileSync(process.argv[2], 'utf8');
    const source = page.match(/<script>([\s\S]*?)<\/script>/)[1];
    const elements = new Map();
    const document = {
      getElementById(id) {
        assert.ok(page.includes('id="' + id + '"'), 'missing element ' + id);
        if (!elements.has(id)) elements.set(id, {querySelectorAll: () => []});
        return elements.get(id);
      },
    };

    const sampledAt = '2026-12-05T12:00:00Z';
    const fresh = {available: true, stale: false, sampledAt};
    const stale = {available: false, stale: true, sampledAt};
    const failed = {available: false, stale: false, sampledAt};
    const data = {
      name: 'Node', host: 'example.test', singbox: 'running', status: 'online',
      cpu: 0, memory: 31, connections: 42, systemConnections: -1,
      metricSamples: {
        singbox: stale, cpu: fresh, memory: failed, connections: stale,
        systemConnections: {available: false, stale: true, sampledAt: null},
      },
    };
    let canFetch = true;
    vm.runInNewContext(source, {
      document, sessionStorage: {getItem: () => ''},
      async fetch(path) {
        if (path === '/api/node/status') {
          return canFetch ? {ok: true, json: async () => data}
            : {ok: false, status: 503, json: async () => ({detail: 'Agent offline'})};
        }
        return {ok: true, json: async () => ({items: path.startsWith('/api/nodes') ? [data] : []})};
      },
    });

    async function checkPage() {
      const refresh = elements.get('refresh').onclick;
      const value = id => elements.get(id).textContent;
      await refresh();
      assert.equal(value('singbox'), 'running（已过期）');
      assert.equal(value('cpu'), '0%');
      assert.equal(value('memory'), '不可用');
      assert.equal(value('connections'), '42（已过期）');
      assert.equal(value('system-connections'), '不可用');
      const row = elements.get('node-list').innerHTML;
      assert.match(row, /class="bad">online（已过期）/);
      assert.match(row, /CPU 0% \/ 内存 不可用/);
      assert.match(row, /代理连接 42（已过期） \/ 系统套接字 不可用/);
      assert.doesNotMatch(row, />-1/);

      canFetch = false;
      await refresh();
      assert.equal(value('singbox'), '不可用（Agent offline）');
      assert.equal(value('cpu'), '不可用');
      assert.equal(value('connections'), '不可用');
    }
    checkPage().catch(error => { console.error(error); process.exitCode = 1; });
    """
    result = subprocess.run(
        [node, "-", str(page)], input=script.encode("utf-8"), capture_output=True, timeout=10
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
