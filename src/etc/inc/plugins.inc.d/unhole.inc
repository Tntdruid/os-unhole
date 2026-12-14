<?php

/*
 * Firewall-regler, der sender DNS gennem unhole. Reglerne laves ud fra to ting: indstillingerne, og hvilke servere der
 * svarede ved den seneste kontrol (monitor.py). Svarer ingen, laves der ingen regler, så nettet aldrig mister DNS her.
 */

const UNHOLE_STATE = '/var/run/unhole.json';
const UNHOLE_TABLE = '/var/run/unhole_bypass.txt';

function unhole_cron()
{
    $jobs = [];
    if ((new \OPNsense\Unhole\Unhole())->general->enabled->isEqual('1')) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d unhole check', '*'];
    }
    return $jobs;
}

/**
 * Seneste kontrol: 'up' er servere, der svarede, og 'also' er andre adresser på de undtagne maskiner.
 * En gammel kontrol tæller ikke.
 */
function unhole_state($path = UNHOLE_STATE)
{
    $state = is_file($path) ? json_decode((string)file_get_contents($path), true) : null;
    if (!is_array($state) || !is_array($state['up'] ?? null) || abs(time() - (int)($state['time'] ?? 0)) > 600) {
        return ['up' => [], 'also' => []];
    }
    return [
        'up' => array_filter($state['up'], 'is_string'),
        /* én ugyldig linje i tabellen ville få pf til at afvise alle regler */
        'also' => array_values(array_filter(
            array_map('strval', array_keys((array)($state['also'] ?? []))),
            fn($ip) => filter_var($ip, FILTER_VALIDATE_IP) !== false
        ))
    ];
}

/** Den første server pr. IP-version, der svarer, i den rækkefølge de er skrevet. */
function unhole_targets($servers, $up)
{
    $targets = [];
    foreach ($servers as $server) {
        $family = str_contains($server, ':') ? 'inet6' : 'inet';
        if (in_array($server, $up, true) && !isset($targets[$family])) {
            $targets[$family] = $server;
        }
    }
    return $targets;
}

/** Firewallens egen adresse på samme net som serveren, ellers null. */
function unhole_own_address($interface, $server)
{
    $found = [];
    foreach ($interface['ifconfig'][str_contains($server, ':') ? 'ipv6' : 'ipv4'] ?? [] as $addr) {
        if (
            empty($addr['link-local']) && !empty($addr['subnetbits']) &&
            \OPNsense\Firewall\Util::isIPInCIDR($server, $addr['ipaddr'] . '/' . $addr['subnetbits'])
        ) {
            /* en fast adresse før en delt (CARP) */
            $found[empty($addr['vhid']) ? 0 : 1][] = $addr['ipaddr'];
        }
    }
    ksort($found);
    return $found ? reset($found)[0] : null;
}

/** Dem, der hverken omdirigeres eller blokeres, som afsender eller modtager. */
function unhole_bypass($fw, $servers, $exempt)
{
    $list = array_merge($servers, $exempt, ['fe80::/10']);
    foreach ($fw->getInterfaceMapping() as $interface) {
        foreach (['ipv4', 'ipv6'] as $family) {
            foreach ($interface['ifconfig'][$family] ?? [] as $addr) {
                if (empty($addr['link-local']) && !empty($addr['ipaddr'])) {
                    $list[] = $addr['ipaddr'];
                }
            }
        }
    }
    return array_values(array_unique($list));
}

function unhole_firewall($fw, $state = UNHOLE_STATE, $table = UNHOLE_TABLE)
{
    $general = (new \OPNsense\Unhole\Unhole())->general;
    if (!$general->enabled->isEqual('1')) {
        return;
    }
    $servers = $general->servers->getValues();
    $seen = unhole_state($state);
    $targets = unhole_targets($servers, $seen['up']);
    if (!$targets) {
        return;
    }
    $bypass = implode("\n", unhole_bypass($fw, $servers, array_merge($general->exempt->getValues(), $seen['also']))) . "\n";
    /* pf afviser alle regler, hvis filen mangler, så uden den laver vi ingen */
    if (@file_put_contents($table, $bypass) !== strlen($bypass)) {
        syslog(LOG_ERR, "unhole: kunne ikke skrive $table, ingen regler lavet");
        return;
    }
    $fw->registerTable('unhole_bypass', true, $table);

    $mapping = iterator_to_array($fw->getInterfaceMapping());
    $forward = method_exists($fw, 'registerDestinationNatRule') ? 'registerDestinationNatRule' : 'registerForwardRule';
    $source = method_exists($fw, 'registerSourceNatRule') ? 'registerSourceNatRule' : 'registerSNatRule';
    foreach ($general->interfaces->getValues() as $name) {
        $interface = $mapping[$name] ?? null;
        /* aldrig mod internettet: så ville alle udefra kunne bruge unhole */
        if (empty($interface['if']) || !empty($interface['gateway']) || !empty($interface['gatewayv6'])) {
            syslog(LOG_WARNING, "unhole: springer $name over, det er slået fra eller har en gateway");
            continue;
        }
        $common = ['interface' => $name, 'protocol' => 'tcp/udp', '#ref' => 'ui/unhole'];
        $block = function ($family, $port, $descr) use ($fw, $common) {
            $fw->registerFilterRule(150000, $common + [
                'type' => 'reject', 'direction' => 'in', 'quick' => true, 'ipprotocol' => $family,
                'from' => '<unhole_bypass>', 'from_not' => true, 'to' => '<unhole_bypass>', 'to_not' => true,
                'to_port' => $port, 'descr' => $descr
            ]);
        };
        foreach (['inet', 'inet6'] as $family) {
            if ($general->dot->isEqual('1')) {
                $block($family, '853', 'unhole: blokér krypteret DNS (DoT/DoQ)');
            }
            if (!$general->mode->isEqual('redirect') || empty($targets[$family])) {
                $block($family, '53', 'unhole: blokér DNS udenom');
                continue;
            }
            $target = $targets[$family];
            /* 700: efter dine egne port forwards (600), så de altid vinder */
            $nat = $common + [
                'ipprotocol' => $family, 'to_port' => '53', 'natreflection' => 'disable', 'descr' => 'unhole: send DNS til unhole'
            ];
            $fw->$forward(700, ['nordr' => true, 'from' => '<unhole_bypass>', 'to' => 'any'] + $nat);
            $fw->$forward(700, [
                'pass' => 'pass', 'from' => $name, 'to' => '<unhole_bypass>', 'to_not' => true,
                'target' => $target, 'local-port' => '53'
            ] + $nat);
            /* På samme net ville unhole svare enheden direkte, og den ville afvise svaret fra en fremmed adresse */
            $own = unhole_own_address($interface, $target);
            if ($own !== null) {
                $fw->$source(90, $common + [
                    'ipprotocol' => $family, 'from' => $name, 'to' => $target, 'dstport' => '53', 'target' => $own,
                    'descr' => 'unhole: svar skal tilbage gennem firewallen'
                ]);
            }
        }
    }
}
