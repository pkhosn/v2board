# 第三方通信密钥

完成面板正常更新（`bash update.sh` 内含 `php artisan v2board:update`）后，进入后台，点击右下角“第三方通信密钥”。本次更新通过既有 SQL 安装/更新机制创建 `v2_server_access_key` 表；没有改变原通信密钥。

创建时填写第三方名称，选择允许访问的节点。节点按类型和 ID 区分，例如 `vmess:1` 与 `vless:1` 不同；至少选择一个节点。新密钥仅创建时显示，请复制到第三方的通信密钥字段，面板地址仍使用原地址。数据库仅保存密钥 SHA-256 摘要，之后无法查看原文。

可编辑名称和节点范围、单独禁用/启用、重新生成或删除。编辑范围不会更换密钥；重新生成后旧值立即失效；禁用和删除下一次请求即生效。操作不影响其他独立密钥或原通信密钥。正在处理中的请求不会被追溯终止，第三方已取得的数据也无法收回。

独立密钥支持现有 V1 UniProxy、Deepbwork、TrojanTidalab、ShadowsocksTidalab 和 V2 server/config 接口，沿用原来的 `token`、`node_type`、`node_id` 参数。兼容 `v2ray` → `vmess`、`hysteria2` → `hysteria` 的既有映射。统一节点使用 `v2node:ID`。密钥授予所选节点原有节点接口能力（配置、用户及上报），不提供后台管理权限；本版不细分接口操作权限。

如管理页面提示数据库错误，检查面板更新输出，并确认已经执行 `php artisan v2board:update` 和新表已创建。原密钥鉴权不依赖新表，不会因为尚未建表而使旧节点失效。原密钥拥有原有的全局节点权限，不应交给第三方。

## 本地验证

沿用项目 PHPUnit（测试数据库为内存 SQLite，不连接生产数据库）：

```sh
docker run --rm -e APP_KEY=local-server-keys-test-key -v "$PWD":/var/www/html -w /var/www/html v2board-php:local php vendor/bin/phpunit
```

`ServerAccessKeyTest` 覆盖密钥摘要和列表隐藏、独立密钥隔离、禁用/启用/删除/重建、节点类型与 ID 越权、非法输入、修改范围不旋转密钥、所有节点控制器统一鉴权、管理员 API 与普通用户拒绝、未建新表时原密钥兼容。

本地另使用 MySQL 8.0 验证新表 SQL 可创建及重复执行；Chromium 使用渲染后的页面与模拟 API 验证创建、节点选择、禁用、重建、编辑、清除密钥和删除，无页面脚本异常。浏览器测试不代表生产环境或真实第三方已经完成联调。
