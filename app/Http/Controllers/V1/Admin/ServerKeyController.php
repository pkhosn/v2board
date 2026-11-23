<?php

namespace App\Http\Controllers\V1\Admin;

use App\Http\Controllers\Controller;
use App\Models\ServerAccessKey;
use App\Services\ServerKeyService;
use App\Services\ServerService;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;

class ServerKeyController extends Controller
{
    public function fetch()
    {
        return response(['data' => ServerAccessKey::orderBy('id', 'desc')->get()]);
    }

    public function nodes()
    {
        $nodes = [];
        foreach (ServerKeyService::TYPES as $type) {
            $model = 'App\\Models\\Server' . ucfirst($type);
            foreach ($model::select(['id', 'name'])->orderBy('id')->get() as $server) {
                $nodes[] = ['value' => $type . ':' . $server->id, 'name' => $server->name];
            }
        }
        return response(['data' => $nodes]);
    }

    public function save(Request $request)
    {
        $params = $request->validate([
            'id' => 'sometimes|integer|min:1',
            'name' => 'required|string|max:100',
            'nodes' => 'required|array|min:1|max:1000',
            'nodes.*' => 'required|string|distinct',
        ]);
        foreach ($params['nodes'] as $node) {
            $parts = explode(':', $node);
            if (count($parts) !== 2 || !in_array($parts[0], ServerKeyService::TYPES, true)
                || !preg_match('/\A[1-9][0-9]*\z/', $parts[1])
                || !(new ServerService())->getServer($parts[1], $parts[0])) {
                throw ValidationException::withMessages(['nodes' => '请选择有效的节点类型与 ID']);
            }
        }
        $key = isset($params['id']) ? ServerAccessKey::findOrFail($params['id']) : new ServerAccessKey();
        $key->name = $params['name'];
        $key->nodes = array_values($params['nodes']);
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
