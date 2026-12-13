<?php

namespace OPNsense\Unhole\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'unhole';
    protected static $internalModelClass = 'OPNsense\Unhole\Unhole';
}
