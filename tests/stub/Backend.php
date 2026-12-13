<?php

namespace OPNsense\Core;

/** configd findes ikke uden for en firewall, og modellerne ville vente på den. */
class Backend
{
    public function __call($name, $args)
    {
        return '';
    }
}
