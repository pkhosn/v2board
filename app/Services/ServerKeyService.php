<?php

namespace App\Services;

use App\Models\ServerAccessKey;
use Illuminate\Http\Request;

class ServerKeyService
{
    public const PERMISSIONS = [
        'config' => '读取节点配置',
        'user' => '读取节点用户',
        'push' => '上报用户流量',
        'alivelist' => '读取在线统计',
        'alive' => '上报在线信息',
    ];

    public static function authorize(Request $request, $permission = null)
    {
        $token = $request->input('token');
        if (!is_string($token) || $token === '') abort(403, 'token is error');
        $master = config('v2board.server_token');
        if (is_string($master) && $master !== '' && hash_equals($master, $token)) return;
        if (!preg_match('/\Asak_[a-f0-9]{64}\z/', $token)) abort(403, 'token is error');
        $key = ServerAccessKey::where('token_hash', hash('sha256', $token))->where('enabled', 1)->first();
        if (!$key) abort(403, 'token is error');
        // Old node-scoped keys require explicit reauthorization before global use.
        if (!is_array($key->permissions)) abort(403, '请在后台重新设置此通信密钥的操作权限');
        $permission = $permission ?? $request->route('action');
        if ($permission === 'submit') $permission = 'push';
        if ($permission !== null && (!isset(self::PERMISSIONS[$permission]) || !in_array($permission, $key->permissions, true))) {
            abort(403, '通信密钥未授权此操作');
        }
    }
}
