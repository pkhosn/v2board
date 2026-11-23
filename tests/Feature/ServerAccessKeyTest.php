<?php

namespace Tests\Feature;

use App\Http\Controllers\V1\Admin\ServerKeyController;
use App\Models\ServerAccessKey;
use App\Services\ServerKeyService;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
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
            $table->text('permissions')->nullable();
            $table->boolean('enabled');
            $table->integer('created_at');
            $table->integer('updated_at');
        });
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

    private function createKey($permissions = ['config'])
    {
        return (new ServerKeyController())->save($this->request(['name' => 'Service', 'permissions' => $permissions]))->getOriginalContent();
    }

    private function denied($token, $permission)
    {
        try {
            ServerKeyService::authorize($this->request(['token' => $token, 'node_id' => 9999]), $permission);
            $this->fail('Unauthorized operation accepted');
        } catch (HttpException $exception) {
            $this->assertSame(403, $exception->getStatusCode());
        }
    }

    public function testAllPermissionCombinationsAndNoNodeRestrictions()
    {
        foreach (array_keys(ServerKeyService::PERMISSIONS) as $allowed) {
            $key = $this->createKey([$allowed]);
            foreach (array_keys(ServerKeyService::PERMISSIONS) as $operation) {
                if ($operation === $allowed) {
                    // Authorization is independent of node ID/type; downstream controllers still validate nodes.
                    foreach ([['node_id' => 1, 'node_type' => 'vmess'], ['node_id' => 999, 'node_type' => 'vless']] as $node) {
                        ServerKeyService::authorize($this->request($node + ['token' => $key['token']]), $operation);
                    }
                    $this->assertTrue(true);
                } else {
                    $this->denied($key['token'], $operation);
                }
            }
            $this->denied($key['token'], 'unknown');
        }
        $key = $this->createKey([]);
        foreach (array_keys(ServerKeyService::PERMISSIONS) as $operation) $this->denied($key['token'], $operation);
    }

    public function testIndependentKeysRotateDisableDeleteAndEditPermissionsImmediately()
    {
        $controller = new ServerKeyController();
        $a = $this->createKey(['config']);
        $b = $this->createKey(['user']);
        $id = $a['data']->id;
        $this->assertNotSame($a['token'], $b['token']);
        $this->assertSame(hash('sha256', $a['token']), ServerAccessKey::find($id)->token_hash);
        $this->assertArrayNotHasKey('token_hash', $a['data']->toArray());
        $this->assertArrayNotHasKey('nodes', $a['data']->toArray());
        $this->assertStringNotContainsString($a['token'], $controller->fetch()->getContent());
        $controller->update($this->request(['id' => $id, 'enabled' => false]));
        $this->denied($a['token'], 'config');
        ServerKeyService::authorize($this->request(['token' => $b['token']]), 'user');
        $controller->update($this->request(['id' => $id, 'enabled' => true]));
        $updated = $controller->save($this->request(['id' => $id, 'name' => 'Changed', 'permissions' => ['alive']]))->getOriginalContent();
        $this->assertNull($updated['token']);
        $this->denied($a['token'], 'config');
        ServerKeyService::authorize($this->request(['token' => $a['token']]), 'alive');
        $rotated = $controller->rotate($this->request(['id' => $id]))->getOriginalContent()['token'];
        $this->denied($a['token'], 'alive');
        ServerKeyService::authorize($this->request(['token' => $rotated]), 'alive');
        $controller->drop($this->request(['id' => $id]));
        $this->denied($rotated, 'alive');
        ServerKeyService::authorize($this->request(['token' => $b['token']]), 'user');
        $this->assertSame(1, ServerAccessKey::count());
    }

    public function testLegacyKeysRequireManualReauthorizationAndMasterRemainsCompatible()
    {
        $key = $this->createKey(['config']);
        $model = ServerAccessKey::find($key['data']->id);
        $model->permissions = null;
        $model->nodes = ['vmess:1'];
        $model->save();
        $this->denied($key['token'], 'config');
        $this->assertSame(['vmess:1'], $model->fresh()->nodes);
        (new ServerKeyController())->save($this->request(['id' => $model->id, 'name' => 'Reviewed', 'permissions' => ['config']]));
        ServerKeyService::authorize($this->request(['token' => $key['token'], 'node_id' => 999]), 'config');
        $this->assertSame([], $model->fresh()->nodes);
        Schema::drop('v2_server_access_key');
        foreach (array_keys(ServerKeyService::PERMISSIONS) as $operation) {
            ServerKeyService::authorize($this->request(['token' => 'original-master']), $operation);
        }
        $this->assertTrue(true);
    }

    public function testInvalidPermissionsAndMalformedTokensAreRejected()
    {
        foreach ([null, '', [], ['bad'], 'wrong', 'sak_' . str_repeat('a', 64)] as $token) $this->denied($token, 'config');
        foreach ([null, 'config', ['unknown'], ['config', 'config'], [1], [['config']]] as $permissions) {
            try {
                $this->createKey($permissions);
                $this->fail('Invalid permissions accepted');
            } catch (ValidationException $exception) {
                $this->assertNotEmpty($exception->errors());
            }
        }
        try {
            (new ServerKeyController())->save($this->request(['name' => 'Missing']));
            $this->fail('Omitted permissions accepted');
        } catch (ValidationException $exception) {
            $this->assertArrayHasKey('permissions', $exception->errors());
        }
    }

    public function testEveryNodeActionRejectsUnselectedOperationBeforeSideEffects()
    {
        $key = $this->createKey([]);
        $classes = [
            'V1\\Server\\UniProxyController' => ['user', 'push', 'config', 'alivelist', 'alive'],
            'V1\\Server\\DeepbworkController' => ['user', 'submit', 'config'],
            'V1\\Server\\TrojanTidalabController' => ['user', 'submit', 'config'],
            'V1\\Server\\ShadowsocksTidalabController' => ['user', 'submit'],
            'V2\\Server\\ServerController' => ['config'],
        ];
        foreach ($classes as $class => $actions) {
            $reflection = new \ReflectionClass('App\\Http\\Controllers\\' . $class);
            foreach ($actions as $action) {
                $controller = $reflection->newInstanceWithoutConstructor();
                try {
                    $controller->$action($this->request(['token' => $key['token']]));
                    $this->fail('Action skipped permission check: ' . $class . ':' . $action);
                } catch (HttpException $exception) {
                    $this->assertSame(403, $exception->getStatusCode());
                }
            }
        }
    }

    public function testLegacySubmitMapsToTrafficPermission()
    {
        $key = $this->createKey(['push']);
        // No real server table exists: reaching the lookup proves the operation check passed.
        foreach (['DeepbworkController', 'TrojanTidalabController', 'ShadowsocksTidalabController'] as $name) {
            $controller = (new \ReflectionClass('App\\Http\\Controllers\\V1\\Server\\' . $name))->newInstanceWithoutConstructor();
            try {
                $controller->submit($this->request(['token' => $key['token'], 'node_id' => 1]));
                $this->fail('Expected test database lookup failure');
            } catch (\Illuminate\Database\QueryException $exception) {
                $this->assertStringContainsString('no such table', $exception->getMessage());
            }
        }
    }

    public function testHttpRoutesRejectUnselectedAndUnknownActions()
    {
        $key = $this->createKey(['user']);
        $params = http_build_query(['token' => $key['token'], 'node_type' => 'vmess', 'node_id' => 1]);
        foreach (['config', 'push', 'alivelist', 'alive', 'getMiddleware'] as $action) {
            $this->getJson('/api/v1/server/UniProxy/' . $action . '?' . $params)->assertForbidden();
        }
        $this->getJson('/api/v2/server/config?' . $params)->assertForbidden();
    }

    public function testAutomaticAndCustomTokensAreShortAndLegacyTokensStillWork()
    {
        $controller = new ServerKeyController();
        $auto = $this->createKey(['config']);
        $this->assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $auto['token']);
        $custom = 'Custom-Service-0123456789';
        $created = $controller->save($this->request(['name' => 'Custom', 'permissions' => ['user'], 'custom_token' => $custom]))->getOriginalContent();
        $this->assertSame($custom, $created['token']);
        ServerKeyService::authorize($this->request(['token' => $custom]), 'user');
        $model = ServerAccessKey::find($auto['data']->id);
        $legacy = 'sak_' . str_repeat('b', 64);
        $model->token_hash = hash('sha256', $legacy);
        $model->save();
        ServerKeyService::authorize($this->request(['token' => $legacy]), 'config');
        $replacement = 'Replacement-0123456789';
        $result = $controller->rotate($this->request(['id' => $model->id, 'custom_token' => $replacement]))->getOriginalContent();
        $this->assertSame($replacement, $result['token']);
        $this->denied($legacy, 'config');
        ServerKeyService::authorize($this->request(['token' => $replacement]), 'config');
        $this->assertSame(['config'], $model->fresh()->permissions);
        $this->assertTrue($model->fresh()->enabled);
        $rotated = $controller->rotate($this->request(['id' => $model->id]))->getOriginalContent()['token'];
        $this->assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $rotated);
        $this->denied($replacement, 'config');
    }

    public function testInvalidOrDuplicateCustomTokensFailWithoutChangingExistingKeys()
    {
        $controller = new ServerKeyController();
        $existing = $this->createKey(['config']);
        foreach (['short', 'valid-0123456789 space', "valid-0123456789\n", str_repeat('a', 256), ['bad'], $existing['token'], 'original-master'] as $custom) {
            // Make the original key long enough to test collision separately from min length validation.
            config(['v2board.server_token' => $custom === 'original-master' ? 'original-master-long' : 'original-master']);
            if ($custom === 'original-master') $custom = 'original-master-long';
            foreach (['save', 'rotate'] as $action) {
                $params = ['custom_token' => $custom, 'name' => 'Rejected', 'permissions' => []];
                if ($action === 'rotate') $params['id'] = $existing['data']->id;
                try {
                    $controller->$action($this->request($params));
                    $this->fail('Invalid or duplicate key accepted');
                } catch (ValidationException $exception) {
                    $this->assertArrayHasKey('custom_token', $exception->errors());
                }
            }
            $this->assertSame(hash('sha256', $existing['token']), ServerAccessKey::find($existing['data']->id)->token_hash);
        }
        $this->assertSame(1, ServerAccessKey::count());
    }

    public function testHttpCustomKeyWhitespaceIsRejectedAndBlankUsesAutomaticToken()
    {
        $prefix = '/api/v1/' . config('v2board.secure_path', config('v2board.frontend_admin_path', hash('crc32b', config('app.key')))) . '/server/key/';
        Cache::put('test-custom-admin', ['id' => 1, 'is_admin' => 1], 60);
        $this->withHeaders(['Authorization' => 'test-custom-admin'])
            ->postJson($prefix . 'save', ['name' => 'Invalid', 'permissions' => [], 'custom_token' => '  Custom-0123456789  '])->assertStatus(422);
        $response = $this->postJson($prefix . 'save', ['name' => 'Automatic', 'permissions' => [], 'custom_token' => ''])->assertOk();
        $this->assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $response->json('token'));
        Cache::forget('test-custom-admin');
    }

    public function testAuthenticatedManagementApiAndOrdinaryUserRejection()
    {
        $prefix = '/api/v1/' . config('v2board.secure_path', config('v2board.frontend_admin_path', hash('crc32b', config('app.key')))) . '/server/key/';
        $this->getJson($prefix . 'fetch')->assertForbidden();
        foreach (['save', 'update', 'rotate', 'drop'] as $action) $this->postJson($prefix . $action, [])->assertForbidden();
        Cache::put('test-admin-session', ['id' => 1, 'is_admin' => 1], 60);
        Cache::put('test-user-session', ['id' => 2, 'is_admin' => 0], 60);
        $this->withHeaders(['Authorization' => 'test-user-session'])->getJson($prefix . 'fetch')->assertForbidden();
        $created = $this->withHeaders(['Authorization' => 'test-admin-session'])
            ->postJson($prefix . 'save', ['name' => 'HTTP key', 'permissions' => ['user', 'alive']])->assertOk()->json();
        $this->assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $created['token']);
        $this->assertSame(['user', 'alive'], $created['data']['permissions']);
        $this->assertArrayNotHasKey('token_hash', $created['data']);
        $this->assertArrayNotHasKey('nodes', $created['data']);
        $this->getJson($prefix . 'fetch')->assertOk()->assertJsonCount(1, 'data');
        $id = $created['data']['id'];
        $this->postJson($prefix . 'update', ['id' => $id, 'enabled' => false])->assertOk();
        $this->denied($created['token'], 'user');
        $this->postJson($prefix . 'rotate', ['id' => $id])->assertOk();
        $this->postJson($prefix . 'drop', ['id' => $id])->assertOk();
        Cache::forget('test-admin-session');
        Cache::forget('test-user-session');
    }
}
