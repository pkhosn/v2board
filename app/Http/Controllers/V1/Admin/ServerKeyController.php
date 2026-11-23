<?php

namespace App\Http\Controllers\V1\Admin;

use App\Http\Controllers\Controller;
use App\Models\ServerAccessKey;
use App\Services\ServerKeyService;
use Illuminate\Http\Request;

class ServerKeyController extends Controller
{
    public function fetch()
    {
        return response(['data' => ServerAccessKey::orderBy('id', 'desc')->get()]);
    }

    public function save(Request $request)
    {
        $params = $request->validate([
            'id' => 'sometimes|integer|min:1',
            'name' => 'required|string|max:100',
            'permissions' => 'present|array|max:5',
            'permissions.*' => 'required|string|distinct|in:' . implode(',', array_keys(ServerKeyService::PERMISSIONS)),
        ]);
        $key = isset($params['id']) ? ServerAccessKey::findOrFail($params['id']) : new ServerAccessKey();
        $key->name = $params['name'];
        $key->permissions = array_values($params['permissions']);
        $key->nodes = [];
        $token = null;
        if (!$key->exists) {
            $token = 'sak_' . bin2hex(random_bytes(32));
            $key->token_hash = hash('sha256', $token);
            $key->enabled = true;
        }
        $key->save();
        return response(['data' => $key, 'token' => $token])->header('Cache-Control', 'no-store');
    }

    public function update(Request $request)
    {
        $params = $request->validate(['id' => 'required|integer|min:1', 'enabled' => 'required|boolean']);
        $key = ServerAccessKey::findOrFail($params['id']);
        $key->enabled = $params['enabled'];
        $key->save();
        return response(['data' => true]);
    }

    public function rotate(Request $request)
    {
        $params = $request->validate(['id' => 'required|integer|min:1']);
        $key = ServerAccessKey::findOrFail($params['id']);
        $token = 'sak_' . bin2hex(random_bytes(32));
        $key->token_hash = hash('sha256', $token);
        $key->save();
        return response(['token' => $token])->header('Cache-Control', 'no-store');
    }

    public function drop(Request $request)
    {
        $params = $request->validate(['id' => 'required|integer|min:1']);
        ServerAccessKey::findOrFail($params['id'])->delete();
        return response(['data' => true]);
    }
}
