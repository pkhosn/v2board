<?php

namespace App\Services;

use App\Models\ServerAccessKey;
use Illuminate\Http\Request;

class ServerKeyService
{
    public const TYPES = ['vmess', 'vless', 'trojan', 'shadowsocks', 'hysteria', 'tuic', 'anytls', 'v2node'];

    public static function authorize(Request $request, $type)
    {
        $token = $request->input('token');
        if (!is_string($token) || $token === '') abort(403, 'token is error');
        $master = config('v2board.server_token');
        if (is_string($master) && $master !== '' && hash_equals($master, $token)) return;
        if (!preg_match('/\Asak_[a-f0-9]{64}\z/', $token)) abort(403, 'token is error');
        $key = ServerAccessKey::where('token_hash', hash('sha256', $token))->where('enabled', 1)->first();
        if (!$key) abort(403, 'token is error');
        if (!is_string($type)) abort(403, 'node type is error');
        $type = ['v2ray' => 'vmess', 'hysteria2' => 'hysteria'][$type] ?? $type;
        $id = $request->input('node_id');
        if (!is_scalar($id) || !preg_match('/\A[1-9][0-9]*\z/', (string)$id)
            || !in_array($type . ':' . $id, $key->nodes, true)) {
            abort(403, '通信密钥无权访问此节点');
        }
    }
}
