<?php

/*
 * Kører pluginnet mod OPNsense' egne klasser og læser de pf-regler, der kommer ud.
 * php tests/rules_test.php <mappe med opnsense/core>
 */

error_reporting(E_ALL);
$core = rtrim($argv[1] ?? __DIR__ . '/../.opnsense-core', '/\\');
$mvc = "$core/src/opnsense/mvc";
$tmp = sys_get_temp_dir() . '/os-unhole-' . getmypid();
@mkdir($tmp);
/* Det, der mangler på Windows, og advarsler fra OPNsense' egen kode, når den ikke kører på en firewall */
defined('LOG_LOCAL2') || define('LOG_LOCAL2', 144);
defined('LOG_LOCAL4') || define('LOG_LOCAL4', 160);
set_error_handler(fn($no, $text, $file) => str_contains(strtr($file, '\\', '/'), '/opnsense/') && !str_contains(strtr($file, '\\', '/'), '/Unhole/'));
if (!function_exists('gettext')) {
    function gettext($text)
    {
        return $text;
    }
}

$appconfig = include "$mvc/tests/app/config/config.php";
$dirs = [__DIR__ . '/../src/opnsense/mvc/app/models/', "$mvc/app/models/", "$mvc/app/library/"];
require __DIR__ . '/stub/Backend.php';
require __DIR__ . '/stub/Phalcon.php';
spl_autoload_register(function ($class) use ($dirs) {
    foreach ($dirs as $dir) {
        $file = $dir . str_replace('\\', '/', $class) . '.php';
        if (is_file($file)) {
            require_once $file;
            return;
        }
    }
});
$app = $appconfig;
$app->update('application.configDir', $tmp);
$app->update('application.tempDir', $tmp);
$app->update('application.modelsDir', $dirs);

function config($general, $nat = '')
{
    global $tmp;
    $xml = '';
    foreach ($general as $key => $value) {
        $xml .= "<$key>$value</$key>";
    }
    file_put_contents("$tmp/config.xml", "<?xml version=\"1.0\"?><opnsense><interfaces>
        <wan><if>igb0</if><descr>WAN</descr><enable>1</enable><ipaddr>dhcp</ipaddr></wan>
        <lan><if>igb1</if><descr>LAN</descr><enable>1</enable><ipaddr>10.10.1.254</ipaddr><subnet>24</subnet></lan>
        <opt1><if>igb2</if><descr>IOT</descr><enable>1</enable><ipaddr>10.20.0.1</ipaddr><subnet>24</subnet></opt1>
        </interfaces><OPNsense>$nat<unhole><general>$xml</general></unhole></OPNsense></opnsense>");
    OPNsense\Core\Config::getInstance()->forceReload();
}

const BASE = ['enabled' => 1, 'servers' => '10.10.1.4,10.10.1.17', 'interfaces' => 'lan', 'mode' => 'redirect', 'dot' => 1, 'exempt' => '10.10.1.1'];

function rules($general, $up, $age = 0, $nat = '', $also = [])
{
    global $tmp;
    config($general + BASE, $nat);
    @unlink("$tmp/table");
    file_put_contents("$tmp/state", json_encode(['time' => time() - $age, 'up' => $up, 'also' => array_fill_keys($also, time())]));
    $v4 = fn($ip, $bits = 24) => ['ipaddr' => $ip, 'subnetbits' => $bits];
    $v6 = fn($ip, $ll = false) => ['ipaddr' => $ip, 'subnetbits' => 64, 'link-local' => $ll];
    $map = [
        'wan' => ['if' => 'igb0', 'gateway' => '203.0.113.1', 'gatewayv6' => null, 'ifconfig' => ['ipv4' => [$v4('203.0.113.5')], 'ipv6' => []]],
        'lan' => ['if' => 'igb1', 'gateway' => null, 'gatewayv6' => null, 'ifconfig' => [
            'ipv4' => [$v4('10.10.1.253') + ['vhid' => '1'], $v4('10.10.1.254')], 'ipv6' => [$v6('fe80::1', true), $v6('fd00:1::1')]]],
        'opt1' => ['if' => 'igb2', 'gateway' => null, 'gatewayv6' => null, 'ifconfig' => ['ipv4' => [$v4('10.20.0.1')], 'ipv6' => []]],
    ];
    $fw = new OPNsense\Firewall\Plugin();
    $fw->setInterfaceMapping($map);
    unhole_firewall($fw, "$tmp/state", "$tmp/table");
    $lines = fn($text) => array_values(array_filter(array_map(
        fn($l) => trim(preg_replace(['/ label "[^"]*"/', '/\s+/', '/ # .*/'], ['', ' ', ''], $l)),
        explode("\n", $text)
    ), fn($l) => $l !== '' && !str_starts_with($l, '# [')));
    $table = is_file("$tmp/table") ? file("$tmp/table", FILE_IGNORE_NEW_LINES) : [];
    return [$lines($fw->outputNatRules()), $lines($fw->outputFilterRules()), $table, $fw->tablesToText()];
}

$count = 0;
function same($what, $got, $want)
{
    global $count, $failed;
    if ($got !== $want) {
        $failed = true;
        echo "FEJL  $what\n  ventede: " . json_encode($want, 448) . "\n  fik:     " . json_encode($got, 448) . "\n";
    } else {
        $count++;
    }
}

require __DIR__ . '/../src/etc/inc/plugins.inc.d/unhole.inc';
$P = '{tcp udp}';
$B = '<unhole_bypass>';
$block = fn($if, $family, $port) => "block return in quick on $if $family proto $P from {!$B} to {!$B} port {{$port}}";

[$nat, $filter, $table, $tables] = rules([], ['10.10.1.4', '10.10.1.17']);
same('omdirigering på samme net', $nat, [
    "nat on igb1 inet proto $P from (igb1:network) to 10.10.1.4 port 53 -> 10.10.1.254 port 1024:65535",
    "no rdr on igb1 inet proto $P from {{$B}} to {any} port {53}",
    "rdr pass on igb1 inet proto $P from {(igb1:network)} to {!$B} port {53} -> 10.10.1.4 port 53",
]);
same('IPv6 uden server og DoT blokeres', $filter, [$block('igb1', 'inet', 853), $block('igb1', 'inet6', 853), $block('igb1', 'inet6', 53)]);
same('undtagelser', $table, ['10.10.1.4', '10.10.1.17', '10.10.1.1', 'fe80::/10', '203.0.113.5', '10.10.1.253', '10.10.1.254', 'fd00:1::1', '10.20.0.1']);
same('også andre adresser på undtagne maskiner', array_slice(rules([], ['10.10.1.4'], 0, '', ['fd00:1::53', 'skrald', '10.10.1.9'])[2], 0, 6), ['10.10.1.4', '10.10.1.17', '10.10.1.1', 'fd00:1::53', '10.10.1.9', 'fe80::/10']);
same('tabellen peger på filen', $tables, "table <unhole_bypass> persist file \"$tmp/table\"\n");

same('skifter til nummer to', rules([], ['10.10.1.17'])[0][2], "rdr pass on igb1 inet proto $P from {(igb1:network)} to {!$B} port {53} -> 10.10.1.17 port 53");
foreach (['ingen svarer' => [[], []], 'ukendt server' => [[], ['9.9.9.9']], 'slået fra' => [['enabled' => 0], ['10.10.1.4']]] as $what => $args) {
    same($what, rules(...$args), [[], [], [], '']);
}
same('gammel kontrol tæller ikke', rules([], ['10.10.1.4'], 900), [[], [], [], '']);
same('aldrig på WAN', rules(['interfaces' => 'wan'], ['10.10.1.4'])[0], []);
same('aldrig på WAN, heller ikke blokering', rules(['interfaces' => 'wan', 'mode' => 'block'], ['10.10.1.4'])[1], []);

same('andet net: unhole ser den rigtige enhed', rules(['interfaces' => 'opt1'], ['10.10.1.4'])[0], [
    "no rdr on igb2 inet proto $P from {{$B}} to {any} port {53}",
    "rdr pass on igb2 inet proto $P from {(igb2:network)} to {!$B} port {53} -> 10.10.1.4 port 53",
]);
$six = rules(['servers' => '10.10.1.4,fd00:1::4', 'dot' => 0], ['10.10.1.4', 'fd00:1::4']);
same('IPv6-server', [$six[0][1], $six[0][5], $six[1]], [
    "nat on igb1 inet6 proto $P from (igb1:network) to fd00:1::4 port 53 -> fd00:1::1 port 1024:65535",
    "rdr pass on igb1 inet6 proto $P from {(igb1:network)} to {!$B} port {53} -> fd00:1::4 port 53", []]);
same('blokering i stedet', array_slice(rules(['mode' => 'block', 'dot' => 0], ['10.10.1.4']), 0, 2), [[], [$block('igb1', 'inet', 53), $block('igb1', 'inet6', 53)]]);

$reflection = '<Firewall><Filter><settings><nat><reflection_dnat>1</reflection_dnat></nat></settings></Filter></Firewall>';
same('NAT-reflection flytter ikke reglen til andre net', count(preg_grep('/^rdr/', rules([], ['10.10.1.4'], 0, $reflection)[0])), 1);

$errors = function ($general) {
    config($general + BASE);
    $out = [];
    foreach ((new OPNsense\Unhole\Unhole())->performValidation(true) as $message) {
        $out[] = str_replace('general.', '', $message->getField());
    }
    sort($out);
    return array_values(array_unique($out));
};
same('gyldigt', $errors([]), []);
same('WAN afvises', $errors(['interfaces' => 'lan,wan']), ['interfaces']);
same('mangler', $errors(['servers' => '', 'interfaces' => '']), ['interfaces', 'servers']);
same('tomt er i orden, når det er slået fra', $errors(['enabled' => 0, 'servers' => '', 'interfaces' => '', 'exempt' => '']), []);
foreach (['fe80::4', '10.10.1.0/24', 'unhole.lan', 'any'] as $bad) {
    same("server $bad", $errors(['servers' => $bad]), ['servers']);
}
same('undtaget net', $errors(['exempt' => '10.30.0.0/16,fd00::/64']), []);
same('cron kun når det er slået til', [count((config(BASE) ?? unhole_cron())), count((config(['enabled' => 0] + BASE) ?? unhole_cron()))], [1, 0]);

file_put_contents("$tmp/all.conf", implode("\n", ["table $B persist", ...$six[0], ...$six[1], ...$nat, ...$filter]) . "\n");
if (PHP_OS_FAMILY == 'BSD') {
    exec("/sbin/pfctl -nf $tmp/all.conf 2>&1", $out, $code);
    same('pf godkender reglerne: ' . implode(' ', $out), $code, 0);
}
array_map('unlink', array_filter(glob("$tmp/*"), 'is_file'));
echo empty($failed) ? "OK, $count kontroller\n" : "";
exit(empty($failed) ? 0 : 1);
