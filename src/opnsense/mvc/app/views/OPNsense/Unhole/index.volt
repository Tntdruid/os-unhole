<script>
    $( document ).ready(function() {
        function show(data) {
            // Tekst sættes altid med .text(), så intet udefra kan blive til HTML
            const rows = (data.servers || []).map(s => $('<tr>').append(
                $('<td>').text(s.ip),
                $('<td>').text(s.up ? 'Answers' : 'No answer').addClass(s.up ? 'text-success' : 'text-danger'),
                $('<td>').text(s.up ? s.ms + ' ms' : s.error || ''),
                $('<td>').text((data.active || []).includes(s.ip) ? 'In use' : '')));
            $('#unholeServers').empty().append(rows);
            const also = data.active && data.active.length ? data.also || [] : [];
            $('#unholeAlso').toggleClass('hidden', !also.length).text('Same machines, also exempt: ' + also.join(', '));
            let text = 'Off. There are no rules in the firewall.', style = 'alert-info';
            if (data.status === 'failed') {
                [text, style] = ['Could not get the status. See the log under System: Log Files: Backend.', 'alert-danger'];
            } else if (data.enabled && (data.active || []).length) {
                [text, style] = ['On. Bypassing DNS is ' + (data.mode === 'block' ? 'blocked.' : 'sent to ' + data.active.join(' and ') + '.'), 'alert-success'];
            } else if (data.enabled) {
                [text, style] = ['No unhole server answers, so the rules are removed until one of them answers again.', 'alert-warning'];
            }
            $('#unholeState').removeClass('alert-info alert-danger alert-success alert-warning hidden').addClass(style).text(text);
        }
        const status = () => ajaxGet('/api/unhole/service/status', {}, show);

        mapDataToFormUI({'frm_general': '/api/unhole/settings/get'}).done(function() {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        status();
        setInterval(() => { if (!document.hidden) status(); }, 30000);

        $('#applyAct').SimpleActionButton({
            onPreAction: function() {
                const saved = new $.Deferred();
                saveFormToEndpoint('/api/unhole/settings/set', 'frm_general', saved.resolve, true, saved.reject);
                return saved;
            },
            onAction: show
        });
    });
</script>

<div class="alert alert-info hidden" role="alert" id="unholeState"></div>
<div class="content-box">
    {{ partial("layout_partials/base_form",['fields':generalForm,'id':'frm_general']) }}
    <div class="col-md-12">
        <br/>
        <button class="btn btn-primary" id="applyAct" type="button"
            data-endpoint="/api/unhole/service/reconfigure"
            data-label="{{ lang._('Apply') }}"
            data-error-title="unhole"></button>
        <br/><br/>
    </div>
</div>
<br/>
<div class="content-box">
    <table class="table table-condensed">
        <thead><tr><th>Server</th><th>State</th><th>Response time</th><th></th></tr></thead>
        <tbody id="unholeServers"></tbody>
    </table>
    <p class="hidden" id="unholeAlso" style="padding: 0 8px"></p>
</div>
