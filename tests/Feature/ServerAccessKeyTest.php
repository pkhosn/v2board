<?php

namespace Tests\Feature;

use App\Http\Controllers\V1\Admin\ServerKeyController;
use App\Models\ServerAccessKey;
use App\Services\ServerKeyService;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Schema;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tests\TestCase;

class ServerAccessKeyTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        config(['database.default' => 'sqlite', 'database.connections.sqlite.database' => ':memory:', 'v2board.server_token' => 'original-master']);
        DB::purge('sqlite');
        Schema::create('v2_server_access_key', function (Blueprint $table) {
            $table->increments('id');
            $table->string('name');
            $table->string('token_hash')->unique();
            $table->text('nodes');
            $table->boolean('enabled');
            $table->integer('created_at');
            $table->integer('updated_at');
        });
        foreach (ServerKeyService::TYPES as $type) {
            Schema::create('v2_server_' . $type, function (Blueprint $table) {
                $table->increments('id');
                $table->string('name');
            });
            DB::table('v2_server_' . $type)->insert(['id' => 1, 'name' => 'Test node']);
        }
    }

    protected function tearDown(): void
    {
        DB::disconnect('sqlite');
        parent::tearDown();
    }

    private function request($params)
    {
        return Request::create('/test', 'POST', $params);
    }

    private function createKey($name, $nodes)
    {
        return (new ServerKeyController())->save($this->request(['name' => $name, 'nodes' => $nodes]))->getOriginalContent();
    }

    private function denied($token, $type, $node)
    {
        try {
            ServerKeyService::authorize($this->request(['token' => $token, 'node_id' => $node]), $type);
            $this->fail('Unauthorized access accepted');
        } catch (HttpException $exception) {
            $this->assertSame(403, $exception->getStatusCode());
        }
    }

    public function testIndependentKeysRotateDisableDeleteWithoutAffectingOthers()
    {
        $controller = new ServerKeyController();
        $a = $this->createKey('Service A', ['vmess:1']);
        $b = $this->createKey('Service B', ['vless:1']);
        $id = $a['data']->id;
        $this->assertNotSame($a['token'], $b['token']);
        $this->assertSame(hash('sha256', $a['token']), ServerAccessKey::find($id)->token_hash);
        $this->assertArrayNotHasKey('token_hash', $a['data']->toArray());
        $this->assertStringNotContainsString($a['token'], $controller->fetch()->getContent());
        ServerKeyService::authorize($this->request(['token' => $a['token'], 'node_id' => 1]), 'v2ray');
        $controller->update($this->request(['id' => $id, 'enabled' => false]));
        $this->denied($a['token'], 'vmess', 1);
        ServerKeyService::authorize($this->request(['token' => $b['token'], 'node_id' => 1]), 'vless');
        $controller->update($this->request(['id' => $id, 'enabled' => true]));
        $rotated = $controller->rotate($this->request(['id' => $id]))->getOriginalContent()['token'];
        $this->denied($a['token'], 'vmess', 1);
        ServerKeyService::authorize($this->request(['token' => $rotated, 'node_id' => 1]), 'vmess');
        $controller->drop($this->request(['id' => $id]));
        $this->denied($rotated, 'vmess', 1);
        ServerKeyService::authorize($this->request(['token' => $b['token'], 'node_id' => 1]), 'vless');
        ServerKeyService::authorize($this->request(['token' => 'original-master']), 'any-type');
        $this->assertSame(1, ServerAccessKey::count());
    }

    public function testExactScopeAndMalformedInputsAreRejected()
    {
        $key = $this->createKey('Restricted', ['vmess:1', 'hysteria:1']);
        foreach ([['vless', 1], ['vmess', 2], ['vmess', '01'], ['vmess', ['1']], [['vmess'], 1], ['vmess', '1x']] as $case) {
            $this->denied($key['token'], $case[0], $case[1]);
        }
        foreach ([null, '', [], 'wrong', 'sak_' . str_repeat('a', 64)] as $token) $this->denied($token, 'vmess', 1);
        ServerKeyService::authorize($this->request(['token' => $key['token'], 'node_id' => 1]), 'hysteria2');
        $this->assertTrue(true);
    }

    public function testEditingScopeDoesNotRotateTokenAndInvalidScopeFails()
    {
        $key = $this->createKey('Restricted', ['vmess:1']);
        $controller = new ServerKeyController();
        $updated = $controller->save($this->request(['id' => $key['data']->id, 'name' => 'Renamed', 'nodes' => ['vless:1']]))->getOriginalContent();
        $this->assertNull($updated['token']);
        $this->denied($key['token'], 'vmess', 1);
        ServerKeyService::authorize($this->request(['token' => $key['token'], 'node_id' => 1]), 'vless');
        foreach ([[], ['vmess:2'], ['vmess:01'], ['unknown:1'], ['vmess:1', 'vmess:1']] as $nodes) {
            try {
                $this->createKey('Invalid', $nodes);
                $this->fail('Invalid scope accepted');
            } catch (ValidationException $exception) {
                $this->assertNotEmpty($exception->errors());
            }
        }
        $this->assertCount(8, $controller->nodes()->getOriginalContent()['data']);
    }

    public function testEveryNodeControllerRejectsOutOfScopeBeforeLookingUpNode()
    {
        $key = $this->createKey('Restricted', ['vmess:1']);
        foreach ([
            'App\\Http\\Controllers\\V1\\Server\\UniProxyController',
            'App\\Http\\Controllers\\V1\\Server\\DeepbworkController',
            'App\\Http\\Controllers\\V1\\Server\\TrojanTidalabController',
            'App\\Http\\Controllers\\V1\\Server\\ShadowsocksTidalabController',
            'App\\Http\\Controllers\\V2\\Server\\ServerController',
        ] as $class) {
            try {
                new $class($this->request(['token' => $key['token'], 'node_id' => 2, 'node_type' => 'vmess']));
                $this->fail('Controller did not enforce scope');
            } catch (HttpException $exception) {
                $this->assertSame(403, $exception->getStatusCode());
            }
        }
    }

    public function testManagementRoutesRequireAdministratorAndMasterNeedsNoNewTable()
    {
        $prefix = '/api/v1/' . config('v2board.secure_path', config('v2board.frontend_admin_path', hash('crc32b', config('app.key')))) . '/server/key/';
        $this->getJson($prefix . 'fetch')->assertForbidden();
        foreach (['save', 'update', 'rotate', 'drop'] as $action) $this->postJson($prefix . $action, [])->assertForbidden();
        Schema::drop('v2_server_access_key');
        ServerKeyService::authorize($this->request(['token' => 'original-master']), 'vmess');
        $this->assertTrue(true);
    }

    public function testAuthenticatedManagementApiAndOrdinaryUserRejection()
    {
        $prefix = '/api/v1/' . config('v2board.secure_path', config('v2board.frontend_admin_path', hash('crc32b', config('app.key')))) . '/server/key/';
        Cache::put('test-admin-session', ['id' => 1, 'is_admin' => 1], 60);
        Cache::put('test-user-session', ['id' => 2, 'is_admin' => 0], 60);
        $this->withHeaders(['Authorization' => 'test-user-session'])->getJson($prefix . 'fetch')->assertForbidden();
        $created = $this->withHeaders(['Authorization' => 'test-admin-session'])
            ->postJson($prefix . 'save', ['name' => 'HTTP key', 'nodes' => ['vless:1']])->assertOk()->json();
        $this->assertStringStartsWith('sak_', $created['token']);
        $this->assertArrayNotHasKey('token_hash', $created['data']);
        $this->getJson($prefix . 'nodes')->assertOk()->assertJsonCount(8, 'data');
        $this->getJson($prefix . 'fetch')->assertOk()->assertJsonCount(1, 'data');
        $id = $created['data']['id'];
        $this->postJson($prefix . 'update', ['id' => $id, 'enabled' => false])->assertOk();
        $this->denied($created['token'], 'vless', 1);
        $this->postJson($prefix . 'rotate', ['id' => $id])->assertOk();
        $this->postJson($prefix . 'drop', ['id' => $id])->assertOk();
        Cache::forget('test-admin-session');
        Cache::forget('test-user-session');
    }
}
