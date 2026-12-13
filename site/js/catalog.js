// Filtering for the protocol catalogue's index (protocols/index.html).
// The table is complete without this script; all it does is hide rows. Each row carries what
// it can be filtered by: data-search (name, aliases, stack, description, lower case),
// data-roles ("server client"), data-maturity ("server:stable client:beta") and
// data-families ("tcp http"). The filters are mirrored in the URL so a view can be linked.
(function () {
    var form = document.getElementById('catalog-filters');
    var table = document.getElementById('catalog-table');
    if (!form || !table) return;

    var rows = Array.prototype.slice.call(table.tBodies[0].rows);
    var fields = {
        q: document.getElementById('filter-q'),
        role: document.getElementById('filter-role'),
        maturity: document.getElementById('filter-maturity'),
        family: document.getElementById('filter-family')
    };
    var count = document.getElementById('filter-count');
    var empty = document.getElementById('filter-empty');

    function words(attr, row) {
        return (row.getAttribute(attr) || '').split(' ');
    }

    function matches(row, f) {
        var roles = words('data-roles', row);
        if (f.role === 'both' ? roles.length < 2 : f.role && roles.indexOf(f.role) < 0) return false;
        if (f.maturity) {
            // With a role chosen, that role's maturity; otherwise either role's.
            var wanted = (f.role && f.role !== 'both' ? [f.role] : ['server', 'client'])
                .map(function (role) { return role + ':' + f.maturity; });
            var have = words('data-maturity', row);
            if (!wanted.some(function (w) { return have.indexOf(w) >= 0; })) return false;
        }
        if (f.family && words('data-families', row).indexOf(f.family) < 0) return false;
        var haystack = row.getAttribute('data-search') || '';
        return f.q.every(function (term) { return haystack.indexOf(term) >= 0; });
    }

    function apply() {
        var f = {
            q: fields.q.value.toLowerCase().split(/\s+/).filter(Boolean),
            role: fields.role.value,
            maturity: fields.maturity.value,
            family: fields.family.value
        };
        var shown = 0;
        rows.forEach(function (row) {
            var ok = matches(row, f);
            row.hidden = !ok;
            if (ok) shown++;
        });
        count.textContent = shown + ' of ' + rows.length;
        empty.hidden = shown > 0;

        var params = new URLSearchParams();
        Object.keys(fields).forEach(function (key) {
            if (fields[key].value) params.set(key, fields[key].value);
        });
        var query = params.toString();
        try {
            history.replaceState(null, '', query ? '?' + query : location.pathname);
        } catch (e) { /* file:// pages may refuse; the filter still works */ }
    }

    var initial = new URLSearchParams(location.search);
    Object.keys(fields).forEach(function (key) {
        var value = initial.get(key);
        if (value === null) return;
        fields[key].value = value;
    });

    form.addEventListener('input', apply);
    form.addEventListener('submit', function (event) { event.preventDefault(); });
    form.hidden = false;
    apply();
})();
