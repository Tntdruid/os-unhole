<?php

namespace OPNsense\Unhole;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;

class Unhole extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $general = $this->general;
        $fail = function ($field, $text) use ($messages) {
            $messages->appendMessage(new Message($text, 'general.' . $field));
        };
        if ($general->enabled->isEqual('1')) {
            if (!$general->servers->getValues()) {
                $fail('servers', 'Enter at least one unhole server.');
            }
            if (!$general->interfaces->getValues()) {
                $fail('interfaces', 'Select at least one network.');
            }
        }
        foreach ($general->servers->getValues() as $server) {
            if (preg_match('/^fe[89ab][0-9a-f]:/i', $server)) {
                $fail('servers', "$server is a link-local address. Use the IPv4 address of the server or a routable IPv6 address.");
            }
        }
        foreach ($general->interfaces->getValues() as $name) {
            $config = Config::getInstance()->object()->interfaces->$name ?? null;
            $outside = $config !== null && (
                (!empty((string)$config->gateway) && (string)$config->gateway != 'none') ||
                (!empty((string)$config->gatewayv6) && (string)$config->gatewayv6 != 'none') ||
                in_array((string)$config->ipaddr, ['dhcp', 'ppp', 'pppoe', 'pptp', 'l2tp'])
            );
            if ($name == 'wan' || $outside) {
                $fail('interfaces', strtoupper($name) . ' faces the internet. Only select your own networks.');
            }
        }
        return $messages;
    }
}
