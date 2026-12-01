<?php
/** 仅针对隔离 WordPress 测试库运行，会重建插件日志表。须显式设置 LUMESHIELD_TEST_SITE=1。 */
if (getenv('LUMESHIELD_TEST_SITE') !== '1' || empty($argv[1])) { fwrite(STDERR, "Only isolated test sites: set LUMESHIELD_TEST_SITE=1 and pass wp-load.php\n"); exit(2); }
define('WP_CLI', true);
require $argv[1];
use LumeSeed\LumeShield\{Storage, Settings, Engine, Exceptions, Console, Admin};
$passed=0;
function check($ok,$name) { global $passed; if(!$ok){throw new RuntimeException($name);} $passed++; echo "通过：$name\n"; }
global $wpdb;
$logs=Storage::table('logs'); $rates=Storage::table('rates');
// 重建 1.2 原日志结构，保留一条代表历史数据的记录，再用生产迁移逻辑升级。
$wpdb->query("DROP TABLE IF EXISTS $logs");
$wpdb->query("CREATE TABLE $logs (
id bigint unsigned NOT NULL AUTO_INCREMENT, fingerprint char(64) NOT NULL, created_at bigint unsigned NOT NULL,
last_seen bigint unsigned NOT NULL, ip varchar(45) NOT NULL, method varchar(12) NOT NULL, path varchar(400) NOT NULL,
rule_id varchar(64) NOT NULL, category varchar(24) NOT NULL, field_name varchar(80) NOT NULL, action_name varchar(16) NOT NULL,
hits bigint unsigned NOT NULL DEFAULT 1, PRIMARY KEY(id), UNIQUE KEY fingerprint(fingerprint), KEY last_seen(last_seen),KEY category(category)) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
$wpdb->query($wpdb->prepare("INSERT INTO $logs (fingerprint,created_at,last_seen,ip,method,path,rule_id,category,field_name,action_name,hits) VALUES (%s,%d,%d,'192.0.2.1','POST','/legacy','xss_script','xss','POST','block',7)", str_repeat('a',64),time(),time()));
update_option('lumeseed_lumeshield_db_version','1.2.0');
$legacySettings=Settings::defaults();unset($legacySettings['log_mode'],$legacySettings['log_window'],$legacySettings['disabled_rules']);
$legacySettings['ip_deny']=['192.0.2.99'];update_option(Settings::OPTION,$legacySettings);
check(Storage::install(),'真实 dbDelta 从 1.2 升级到当前版本');
$legacy=$wpdb->get_row("SELECT * FROM $logs WHERE path='/legacy'", ARRAY_A);
check((int)$legacy['hits']===7 && $legacy['log_mode']==='redacted' && $legacy['payload']===null,'升级保留历史记录与次数');
check(Settings::get()['ip_deny']===['192.0.2.99'] && Settings::get()['log_mode']==='redacted','旧配置与新增默认值兼容');
check(Storage::install(),'重复升级可安全执行');
$wpdb->query("DELETE FROM $rates");
$s=Settings::defaults();$s['log_mode']='detailed';$s['log_window']=3600;update_option(Settings::OPTION,$s);
$_SERVER['REQUEST_URI']='/api?token=first';$_SERVER['HTTP_USER_AGENT']='first-agent';
$hit=['id'=>'xss_script','category'=>'xss','field'=>'POST[content]','name'=>'脚本标签','payload'=>'<script>first</script>'];
Storage::record($hit,'192.0.2.10','POST','/api','block');
$first=$wpdb->get_row("SELECT * FROM $logs WHERE ip='192.0.2.10'",ARRAY_A);
check($first && $first['request_uri']==='/api?token=first' && $first['user_agent']==='first-agent','首次详细 URI 和 UA 保存成功');
sleep(1);
$_SERVER['REQUEST_URI']='/api?token=second';$_SERVER['HTTP_USER_AGENT']='second-agent';$hit['payload']='second';
Storage::record($hit,'192.0.2.10','POST','/api','block');
Storage::record($hit,'192.0.2.10','POST','/api','block');
$row=$wpdb->get_row("SELECT * FROM $logs WHERE ip='192.0.2.10'",ARRAY_A);
check((int)$row['hits']===3 && (int)$wpdb->get_var("SELECT COUNT(*) FROM $logs WHERE ip='192.0.2.10'")===1,'重复三次只保留一行并累加到 3');
check($row['payload']==='<script>first</script>' && $row['request_uri']==='/api?token=first' && $row['user_agent']==='first-agent','重复事件不覆盖首次详情');
check((int)$row['last_seen']>(int)$first['last_seen'] && $row['created_at']===$first['created_at'],'更新最后时间，保持首次时间');
check(Exceptions::fromLog($row)==='POST /api POST[content] xss_script','真实日志可生成精确例外');
Storage::record($hit,'192.0.2.10','GET','/api','block');
$hit['field']='POST[other]';Storage::record($hit,'192.0.2.10','POST','/api','block');
check((int)$wpdb->get_var("SELECT COUNT(*) FROM $logs WHERE ip='192.0.2.10'")===3,'方法与字段不同分别聚合');
$s['log_mode']='redacted';update_option(Settings::OPTION,$s);$hit['field']='POST[content]';
Storage::record($hit,'192.0.2.10','POST','/api','block');
$redacted=$wpdb->get_row("SELECT * FROM $logs WHERE log_mode='redacted' AND ip='192.0.2.10'",ARRAY_A);
check($redacted['payload']==='' && $redacted['request_uri']==='' && $redacted['user_agent']==='','切回脱敏模式不再持久化详细内容');
check((int)$wpdb->get_var("SELECT COUNT(*) FROM $logs WHERE log_mode='detailed'")===3,'模式切换不覆盖已保存详情');
// 用历史时间修改聚合键，模拟旧窗口；新请求应生成新窗口记录。
$wpdb->update($logs,['fingerprint'=>str_repeat('b',64),'created_at'=>time()-7200,'last_seen'=>time()-7200],['id'=>$redacted['id']]);
Storage::record($hit,'192.0.2.10','POST','/api','block');
check((int)$wpdb->get_var("SELECT COUNT(*) FROM $logs WHERE log_mode='redacted' AND ip='192.0.2.10'")===2,'新窗口生成新记录');
// 详情只输出经过转义的内容。
wp_set_current_user(1);ob_start();Console::logDetails($row);$html=ob_get_clean();
check(str_contains($html,'&lt;script&gt;first&lt;/script&gt;') && !str_contains($html,'<script>first'),'载荷不会在管理界面执行');
check(str_contains($html,'admin.php?page=lumeseed-lumeshield'),'例外链接使用一级菜单入口');
$_GET=['outcome'=>'block','verb'=>'POST','from'=>wp_date('Y-m-d'),'until'=>wp_date('Y-m-d')];
$where=Console::where(Console::filters());
check((int)$wpdb->get_var("SELECT COUNT(*) FROM $logs WHERE $where")>=1,'日期方法处理方式筛选可执行');
ob_start();Console::overview();$html=ob_get_clean();
check(str_contains($html,'今日防护记录') && str_contains($html,'<meter') && $wpdb->last_error==='','概览统计 SQL 与展示正常');
$s=Settings::defaults();$s['retention_days']=1;update_option(Settings::OPTION,$s);
$wpdb->update($logs,['last_seen'=>time()-172800],['id'=>$legacy['id']]);Storage::cleanup();
check($wpdb->get_var($wpdb->prepare("SELECT id FROM $logs WHERE id=%d",$legacy['id']))===null,'保留期限清理包含旧记录');
check(get_option('lumeseed_lumeshield_db_version')===Storage::SCHEMA_VERSION,'迁移完成后版本正确');
// 覆盖安装后、管理后台完成 dbDelta 前，请求仍可按旧格式写入。
$rateHit = Engine::hit('rate_limit', 'rate', 'IP', '请求频率超限') + ['rate_window' => 60, 'rate_limit' => 120];
$rateIp = '192.0.2.215';
$rateRows = static function () use ($wpdb, $logs, $rateIp) {
    return $wpdb->get_results($wpdb->prepare("SELECT * FROM $logs WHERE ip=%s ORDER BY id", $rateIp), ARRAY_A);
};
update_option('lumeseed_lumeshield_db_version', '1.4.4');
$wpdb->query("ALTER TABLE $logs DROP COLUMN rate_window");
$wpdb->query("ALTER TABLE $logs DROP COLUMN rate_limit");
Storage::record($rateHit, $rateIp, 'POST', '/wp-login.php', 'block');
check(count($rateRows()) === 1 && Storage::install(), '旧表先记日志，后台补齐限流字段');
foreach ([120, 120, 180] as $limit) {
    $rateHit['rate_limit'] = $limit;
    Storage::record($rateHit, $rateIp, 'POST', '/wp-login.php', 'block');
}
$rows = $rateRows();
check(count($rows) === 3 && $rows[0]['rate_limit'] === null, '旧限流日志保留，当时的阈值未知');
check((int) $rows[1]['hits'] === 2 && (int) $rows[1]['rate_limit'] === 120 && (int) $rows[2]['rate_limit'] === 180,
    '同一策略聚合，阈值变更产生单独记录');
// 用无害请求路径验证封禁后的聚合；直接走生产数据库写入路径。
$ip = '192.0.2.201';
$banHit = Engine::hit('auto_ban', 'blacklist', 'IP', '频繁命中自动封禁');
$banHit['ban_id'] = 17;
$banHit['blocked_at'] = time();
$banRows = static function () use ($wpdb, $logs, $ip) {
    return $wpdb->get_results($wpdb->prepare("SELECT * FROM $logs WHERE ip=%s ORDER BY id", $ip), ARRAY_A);
};
for ($i = 0; $i < 40; $i++) {
    Storage::record($banHit, $ip, $i % 2 ? 'POST' : 'GET', '/sample-' . $i, 'block');
}
$rows = $banRows();
check(count($rows) === 1 && (int) $rows[0]['hits'] === 40, '同一封禁四十个不同路径和两种方法仅写一行，次数正确');
check($rows[0]['path'] === '/sample-0' && $rows[0]['field_name'] === Storage::BAN_SUMMARY_FIELD, '标记封禁汇总并保留首次路径样本');
ob_start(); Console::overview(); $overview = ob_get_clean();
check(str_contains($overview, '自动封禁后拒绝') && !str_contains($overview, '/sample-0') && $wpdb->last_error === '', '概览显示封禁后拒绝且路径榜排除汇总样本');
$s['log_mode'] = 'detailed'; update_option(Settings::OPTION, $s);
Storage::record($banHit, $ip, 'GET', '/detail', 'block');
check(count($banRows()) === 2 && $banRows()[0]['request_uri'] === '', '切换详细模式时单独汇总');
$s['log_mode'] = 'redacted'; update_option(Settings::OPTION, $s);
$followingDay = static function ($date, $format) {
    return $format === 'Y-m-d' ? '2099-01-01' : $date;
};
add_filter('wp_date', $followingDay, 10, 2);
Storage::record($banHit, $ip, 'GET', '/tomorrow', 'block');
remove_filter('wp_date', $followingDay, 10);
check(count($banRows()) === 3, '站点日期不同分别汇总');
$banHit['blocked_at']++;
Storage::record($banHit, $ip, 'GET', '/after-expiry', 'block');
$banHit['ban_id']++;
Storage::record($banHit, $ip, 'GET', '/after-release', 'block');
check(count($banRows()) === 5, '到期或人工解封后的新封禁彼此独立');
// 先模拟尚未完成后台迁移的 1.4.2 表，再用真实写入验证前向兼容。
$probe = Engine::hit('sensitive_path', 'probe', '路径', '敏感文件探测');
$probeIp = '192.0.2.212';
$probeRows = static function () use ($wpdb, $logs, $probeIp) {
    return $wpdb->get_results($wpdb->prepare("SELECT * FROM $logs WHERE ip=%s ORDER BY id", $probeIp), ARRAY_A);
};
update_option('lumeseed_lumeshield_db_version', '1.4.2');
$wpdb->query("ALTER TABLE $logs DROP COLUMN probe_paths");
Storage::record($probe, $probeIp, 'GET', '/legacy-example', 'block');
check(count($probeRows()) === 1 && !Storage::supportsProbeSamples(), '迁移前按旧格式记录探测');
check(Storage::install() && $probeRows()[0]['probe_paths'] === null, '升级增加样本列并保留旧明细');
$s['log_window'] = 3600; update_option(Settings::OPTION, $s);
$longValue = str_repeat('p', 30);
foreach (['/one?private=first', '/one?private=second', '/One', '/' . $longValue, '/four'] as $i => $path) {
    Storage::record($probe, $probeIp, $i % 2 ? 'HEAD' : 'GET', $path, 'block');
}
$rows = $probeRows();
check(count($rows) === 2 && (int) $rows[1]['hits'] === 5, '首次探测起跨路径和方法合并，保留历史行');
check(explode("\n", $rows[1]['probe_paths']) === ['/one', '/One', '/[已隐藏]'], '按完整脱敏路径区分大小写去重，移除查询串，最多三个样本');
ob_start(); Console::logDetails($rows[1]); $details = ob_get_clean();
check(str_contains($details, '探测路径样本') && str_contains($details, '/[已隐藏]'), '日志详情可见脱敏样本');
ob_start(); Console::overview(); $overview = ob_get_clean();
check(!str_contains($overview, '/one') && !str_contains($overview, '/One') && $wpdb->last_error === '', '路径榜不将累计次数归给首个样本');
Storage::record($probe, $probeIp, 'GET', '/observe', 'observe');
$s['log_mode'] = 'detailed'; update_option(Settings::OPTION, $s);
Storage::record($probe, $probeIp, 'GET', '/detail', 'block');
$s['log_mode'] = 'redacted'; $s['log_window'] = 300; update_option(Settings::OPTION, $s);
Storage::record($probe, $probeIp, 'GET', '/new-window-size', 'block');
Storage::record($banHit, $probeIp, 'GET', '/after-ban', 'block');
$rows = $probeRows();
check(count($rows) === 6 && $rows[5]['rule_id'] === 'auto_ban' && $rows[5]['probe_paths'] === null, '观察、详细、窗口设置变更和封禁后拒绝分开统计');
echo "总计 $passed 项集成检查通过。\n";
