<script>
    $( document ).ready(function() {
        function show(data) {
            // Tekst sættes altid med .text(), så intet udefra kan blive til HTML
            const rows = (data.servers || []).map(s => $('<tr>').append(
                $('<td>').text(s.ip),
                $('<td>').text(s.up ? 'Svarer' : 'Svarer ikke').addClass(s.up ? 'text-success' : 'text-danger'),
                $('<td>').text(s.up ? s.ms + ' ms' : s.error || ''),
                $('<td>').text((data.active || []).includes(s.ip) ? 'I brug' : '')));
            $('#unholeServers').empty().append(rows);
            const also = data.active && data.active.length ? data.also || [] : [];
            $('#unholeAlso').toggleClass('hidden', !also.length).text('Samme maskiner, også undtaget: ' + also.join(', '));
            let text = 'Slået fra. Der er ingen regler i firewallen.', style = 'alert-info';
            if (data.status === 'failed') {
                [text, style] = ['Kunne ikke hente status. Se loggen under System: Log Files: Backend.', 'alert-danger'];
            } else if (data.enabled && (data.active || []).length) {
                [text, style] = ['Slået til. DNS udenom bliver ' + (data.mode === 'block' ? 'blokeret.' : 'sendt til ' + data.active.join(' og ') + '.'), 'alert-success'];
            } else if (data.enabled) {
                [text, style] = ['Ingen unhole-server svarer, så reglerne er taget ud, indtil en af dem svarer igen.', 'alert-warning'];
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
        <thead><tr><th>Server</th><th>Tilstand</th><th>Svartid</th><th></th></tr></thead>
        <tbody id="unholeServers"></tbody>
    </table>
    <p class="hidden" id="unholeAlso" style="padding: 0 8px"></p>
</div>
