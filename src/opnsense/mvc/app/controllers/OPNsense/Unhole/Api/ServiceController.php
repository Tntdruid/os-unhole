<?php

namespace OPNsense\Unhole\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    /** Kontrollér serverne, og læg reglerne ind (eller tag dem ud) med det samme. */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $backend->configdRun('cron restart');
        return $this->answer($backend->configdRun('unhole apply', false, 180));
    }

    public function statusAction()
    {
        return $this->answer((new Backend())->configdRun('unhole status'));
    }

    private function answer($raw)
    {
        $result = json_decode((string)$raw, true);
        return is_array($result) ? $result + ['status' => 'ok'] : ['status' => 'failed'];
    }
}
