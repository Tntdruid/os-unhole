<?php

namespace Phalcon\Filter;

/** OPNsense bruger kun Phalcon til gamle validatorer. Pluginnet har ingen af dem. */
class Validation
{
    public function add($field, $validator)
    {
        throw new \LogicException("uventet Phalcon-validator på $field");
    }

    public function validate($data)
    {
        return [];
    }
}
