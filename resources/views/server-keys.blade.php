<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>第三方通信密钥</title>
<style>body{font:16px system-ui;margin:32px auto;max-width:1000px;padding:0 16px;color:#222}input,select,button{font:inherit;padding:8px;margin:4px}select{width:100%;min-height:160px}table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #ddd;text-align:left}textarea{width:100%;box-sizing:border-box}#message{white-space:pre-wrap;color:#a22}fieldset{margin:20px 0}button{cursor:pointer}</style></head>
<body>
<a href="/{{ $secure_path }}">返回后台</a><h1>第三方通信密钥</h1>
<p>原通信密钥继续使用。每个第三方单独创建密钥，只能访问所选节点；禁用、删除或重新生成后，旧密钥下一次请求即失效。已获取的数据无法通过撤销收回。</p>
<p id="message" role="status"></p>
<fieldset id="secret" hidden><legend>新密钥（仅本次显示，请复制保存）</legend><textarea id="token" rows="3" readonly></textarea><button id="hide-token" type="button">关闭并清除</button></fieldset>
<form id="editor"><fieldset><legend id="editor-title">创建密钥</legend>
<label>名称 <input id="name" maxlength="100" required placeholder="例如：第三方 A"></label>
<label for="nodes">允许访问的节点（可按住 Ctrl / Command 多选）</label><select id="nodes" multiple required></select>
<button type="submit">保存</button><button id="cancel" type="button">取消编辑</button>
</fieldset></form>
<table><thead><tr><th>名称</th><th>节点范围</th><th>状态</th><th>操作</th></tr></thead><tbody id="keys"></tbody></table>
<script>
'use strict';
const apiBase = '/api/v1/' + @json($secure_path) + '/server/key/';
const el = id => document.getElementById(id);
let editing = null;
let nodeNames = {};
async function api(action, body) {
    const authorization = localStorage.getItem('authorization');
    if (!authorization) throw new Error('请先返回后台登录');
    const response = await fetch(apiBase + action, {
        method: body ? 'POST' : 'GET',
        headers: {'Content-Type': 'application/json', 'Accept': 'application/json', 'Authorization': authorization},
        ...(body ? {body: JSON.stringify(body)} : {})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.message || '操作失败，请确认已完成面板数据库更新并以管理员登录');
    return result;
}
function showSecret(token) {el('token').value = token; el('secret').hidden = false;}
function reset() {editing = null; el('editor').reset(); el('editor-title').textContent = '创建密钥';}
async function run(fn) {el('message').textContent = ''; try {await fn();} catch (error) {el('message').textContent = error.message;}}
function button(label, action) {
    const b = document.createElement('button'); b.type = 'button'; b.textContent = label;
    b.onclick = () => run(async () => {b.disabled = true; try {await action();} finally {b.disabled = false;}}); return b;
}
async function refresh() {
    const result = await api('fetch'); el('keys').replaceChildren();
    for (const key of result.data) {
        const row = document.createElement('tr');
        for (const value of [key.name, key.nodes.map(n => (nodeNames[n] || '已删除节点') + ' (' + n + ')').join('、'), key.enabled ? '启用' : '禁用']) {
            const cell = document.createElement('td'); cell.textContent = value; row.append(cell);
        }
        const actions = document.createElement('td');
        actions.append(button('编辑', async () => {
            editing = key.id; el('name').value = key.name; el('editor-title').textContent = '编辑密钥';
            for (const option of el('nodes').options) option.selected = key.nodes.includes(option.value);
        }), button(key.enabled ? '禁用' : '启用', async () => {await api('update', {id:key.id, enabled: !key.enabled}); await refresh();}),
        button('重新生成', async () => {
            if (!confirm('旧密钥将立即失效，确定重新生成？')) return;
            const result = await api('rotate', {id:key.id}); showSecret(result.token); await refresh();
        }), button('删除', async () => {
            if (!confirm('确定删除此密钥？此操作不影响其他密钥。')) return;
            await api('drop', {id:key.id}); if (editing === key.id) reset(); await refresh();
        })); row.append(actions); el('keys').append(row);
    }
}
el('editor').onsubmit = event => {event.preventDefault(); run(async () => {
    const submit = event.submitter; submit.disabled = true;
    try {
        const result = await api('save', {...(editing ? {id:editing} : {}), name:el('name').value, nodes:Array.from(el('nodes').selectedOptions, option => option.value)});
        if (result.token) showSecret(result.token); reset(); await refresh();
    } finally {submit.disabled = false;}
});};
el('cancel').onclick = reset;
el('hide-token').onclick = () => {el('token').value = ''; el('secret').hidden = true;};
run(async () => {
    const result = await api('nodes');
    for (const node of result.data) {
        const option = document.createElement('option'); option.value = node.value; option.textContent = node.name + ' (' + node.value + ')';
        nodeNames[node.value] = node.name; el('nodes').append(option);
    }
    await refresh();
});
</script></body></html>
