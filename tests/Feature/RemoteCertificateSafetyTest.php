<?php

namespace Tests\Feature;

use App\Http\Controllers\V1\Admin\Server\V2nodeController;
use App\Http\Controllers\V2\Server\ServerController;
use App\Models\ServerV2node;
use App\Models\ServerVless;
use App\Models\User;
use App\Services\ServerService;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

class RemoteCertificateSafetyTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        config(['database.default' => 'sqlite', 'database.connections.sqlite.database' => ':memory:', 'v2board.server_token' => 'test-master']);
        DB::purge('sqlite');
        foreach (['v2_server_vless', 'v2_server_v2node'] as $name) {
            Schema::create($name, function (Blueprint $table) {
                $table->increments('id');
                foreach (['group_id', 'route_id', 'name', 'host', 'port', 'server_port', 'tls', 'tls_settings', 'flow', 'network', 'network_settings', 'rate', 'protocol', 'disable_sni', 'zero_rtt_handshake', 'show', 'sort', 'parent_id', 'encryption_settings', 'trusted_x_forwarded_for', 'up_mbps', 'down_mbps', 'obfs_password'] as $column) {
                    $table->text($column)->nullable();
                }
                $table->integer('created_at')->nullable();
                $table->integer('updated_at')->nullable();
            });
        }
    }

    protected function tearDown(): void
    {
        DB::disconnect('sqlite');
        parent::tearDown();
    }

    private function params()
    {
        return ['name' => 'Test node', 'group_id' => [1], 'host' => 'node.example', 'port' => 443,
            'server_port' => 443, 'tls' => 1, 'network' => 'tcp', 'protocol' => 'vless',
            'disable_sni' => 0, 'zero_rtt_handshake' => 0, 'rate' => 1, 'show' => 1,
            'tls_settings' => ['cert_mode' => 'remote', 'server_name' => 'node.example', 'alpn' => ['h3'], 'allow_insecure' => 0]];
    }

    public function testRemoteCertificateCreationAndEditPreserveKeyPairAndPin()
    {
        $controller = new V2nodeController();
        $params = $this->params();
        // A stale pin alone must not prevent creation of a missing certificate pair.
        $params['tls_settings']['pinned_peer_cert_sha256'] = 'stale-pin';
        $controller->save(Request::create('/save', 'POST', $params));
        $node = ServerV2node::first();
        $saved = $node->tls_settings;
        $this->assertTrue(openssl_x509_check_private_key($saved['tls_cert'], $saved['tls_key']));
        $der = base64_decode(preg_replace('/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/', '', $saved['tls_cert']));
        $this->assertSame(hash('sha256', $der), $saved['pinned_peer_cert_sha256']);
        $params['id'] = $node->id;
        $params['tls_settings']['pinned_peer_cert_sha256'] = 'stale-pin';
        $params['name'] = 'Edited';
        $controller->save(Request::create('/save', 'POST', $params));
        $edited = $node->fresh()->tls_settings;
        foreach (['tls_cert', 'tls_key', 'pinned_peer_cert_sha256'] as $field) $this->assertSame($saved[$field], $edited[$field]);
        $this->assertSame(['h3'], $edited['alpn']);
        $this->assertSame(0, $edited['allow_insecure']);
        $request = Request::create('/config', 'GET', ['token' => 'test-master', 'node_id' => $node->id]);
        $response = (new ServerController($request))->config($request)->getOriginalContent();
        $this->assertSame($saved['tls_key'], $response['tls_settings']['tls_key']);
        $this->assertSame($saved['tls_cert'], $response['tls_settings']['tls_cert']);
    }

    public function testDisabledTlsAndRealityDoNotGenerateRemoteCertificates()
    {
        foreach ([0, 2] as $tls) {
            $params = $this->params();
            $params['tls'] = $tls;
            (new V2nodeController())->save(Request::create('/save', 'POST', $params));
            $settings = ServerV2node::orderBy('id', 'desc')->first()->tls_settings;
            $this->assertArrayNotHasKey('tls_cert', $settings);
            $this->assertArrayNotHasKey('tls_key', $settings);
        }
    }

    public function testUserNodeDataFiltersSecretsWithoutChangingStoredOrPublicSettings()
    {
        $secretFields = ['private_key', 'ech_key', 'tls_cert', 'tls_key', 'cert_file', 'key_file', 'provider', 'dns_env'];
        $params = $this->params();
        foreach ($secretFields as $field) $params['tls_settings'][$field] = 'secret-' . $field;
        $params['tls_settings']['ech_config'] = 'public-config';
        $params['tls_settings']['pinned_peer_cert_sha256'] = 'public-pin';
        $params['encryption_settings'] = ['private_key' => 'encryption-secret', 'password' => 'public-password'];
        $params['trusted_x_forwarded_for'] = ['127.0.0.1'];
        $vless = $params;
        unset($vless['trusted_x_forwarded_for']);
        ServerVless::create($vless);
        ServerV2node::create($params);
        $user = new User(['group_id' => 1]);
        $service = new ServerService();
        foreach ([$service->getAvailableVless($user), $service->getAvailableV2node($user)] as $servers) {
            $this->assertCount(1, $servers);
            foreach ($secretFields as $field) $this->assertArrayNotHasKey($field, $servers[0]['tls_settings']);
            $this->assertSame(['h3'], $servers[0]['tls_settings']['alpn']);
            $this->assertSame('public-config', $servers[0]['tls_settings']['ech_config']);
            $this->assertSame('public-pin', $servers[0]['tls_settings']['pinned_peer_cert_sha256']);
            $this->assertSame(0, $servers[0]['tls_settings']['allow_insecure']);
            $this->assertArrayNotHasKey('private_key', $servers[0]['encryption_settings']);
        }
        $this->assertArrayNotHasKey('trusted_x_forwarded_for', $service->getAvailableV2node($user)[0]);
        $this->assertSame('secret-tls_key', ServerV2node::first()->tls_settings['tls_key']);
        $this->assertSame('secret-dns_env', ServerVless::first()->tls_settings['dns_env']);
    }
}
