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
                $fail('servers', 'Skriv mindst én unhole-server.');
            }
            if (!$general->interfaces->getValues()) {
                $fail('interfaces', 'Vælg mindst ét net.');
            }
        }
        foreach ($general->servers->getValues() as $server) {
            if (preg_match('/^fe[89ab][0-9a-f]:/i', $server)) {
                $fail('servers', "$server gælder kun på ét kabel. Brug serverens IPv4 eller en rigtig IPv6-adresse.");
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
                $fail('interfaces', strtoupper($name) . ' går ud mod internettet. Vælg kun dine egne net.');
            }
        }
        return $messages;
    }
}
