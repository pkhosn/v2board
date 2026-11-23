<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class ServerAccessKey extends Model
{
    protected $table = 'v2_server_access_key';
    protected $dateFormat = 'U';
    protected $guarded = ['id'];
    protected $hidden = ['token_hash', 'nodes'];
    protected $casts = ['nodes' => 'array', 'permissions' => 'array', 'enabled' => 'boolean'];
}
