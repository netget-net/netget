// The protocol list on the landing page (index.html#protocols): three orderings and a search.
// The page carries every protocol as a plain A-Z list of links. This script fetches
// protocols/index.json (written by site/build_catalog.py) and replaces that list with the
// stack tree, the landing page's groups or A-Z, switched by buttons.
//
// Every item is folded: it names the protocols directly under it that hold no others as a
// line of links in place of its description, and each one that holds others gets a row of its
// own, one level in. The search hides every row that neither matches nor holds a match, and
// keeps the folded layout: matches stand out, and the protocols around them fade. The view and
// the query are mirrored in the URL so a view can be linked.
(function () {
    var form = document.getElementById('catalog-filters');
    var wrap = document.getElementById('catalog-list');
    if (!form || !wrap || !window.fetch) return;

    var q = document.getElementById('filter-q');
    var count = document.getElementById('filter-count');
    var empty = document.getElementById('filter-empty');
    var buttons = Array.prototype.slice.call(form.querySelectorAll('.cat-views button'));
    var lists = [];
    var current = 'stack';

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = text;
        return node;
    }

    function pageOf(slug) { return 'protocols/' + slug + '.html'; }

    function render(data) {
        var protocols = data.protocols;

        // One row: a name (a protocol's link, or a group's heading), its
        // description, and links to the leaves under it, which replace the description.
        function item(label, slug, depth, kids) {
            var li = el('li', 'cat-item');
            var row = el('div', 'cat-row');
            row.style.setProperty('--d', depth);
            var name = el('div', 'cat-name');
            if (slug) {
                var p = protocols[slug];
                li.setAttribute('data-search', p.search);
                var a = el('a', null, p.name);
                a.href = pageOf(slug);
                name.appendChild(a);
                row.appendChild(name);
                row.appendChild(el('p', 'cat-what', p.about));
            } else {
                li.classList.add('cat-group');
                li.setAttribute('data-search', label.toLowerCase());
                name.appendChild(el('span', 'cat-label', label));
                row.appendChild(name);
            }
            var leaves = kids.filter(function (k) { return k[1].length === 0; });
            if (leaves.length) {
                var chips = el('p', 'cat-chips');
                leaves.forEach(function (k, i) {
                    if (i) chips.appendChild(document.createTextNode(', '));
                    var link = el('a', null, protocols[k[0]].name);
                    link.href = pageOf(k[0]);
                    link.title = protocols[k[0]].about;
                    chips.appendChild(link);
                });
                row.appendChild(chips);
            }
            li.appendChild(row);
            if (kids.length) {
                li.classList.add('cat-folded');
                var ul = el('ul', 'cat-children');
                kids.forEach(function (k) { ul.appendChild(item(null, k[0], depth + 1, k[1])); });
                li.appendChild(ul);
            } else {
                li.classList.add('cat-leaf');
            }
            return li;
        }

        function list(view, items) {
            var ul = el('ul', 'cat-list');
            ul.setAttribute('data-view', view);
            items.forEach(function (li) { ul.appendChild(li); });
            return ul;
        }

        lists = [
            list('stack', data.stack.map(function (n) { return item(null, n[0], 0, n[1]); })),
            list('group', data.group.map(function (g) {
                return item(g[0], null, 0, g[1].map(function (slug) { return [slug, []]; }));
            })),
            list('name', data.name.map(function (slug) { return item(null, slug, 0, []); })),
        ];
        wrap.textContent = '';
        lists.forEach(function (l) { wrap.appendChild(l); });
        fitNames();
        if (document.fonts && document.fonts.ready) document.fonts.ready.then(fitNames);
    }

    // Size each list's name column to its widest name at that name's depth, so the column is
    // no wider than it needs to be. Text is measured on a canvas in the element's own font, so
    // rows a search has hidden count too and the column does not move while typing.
    var canvas = document.createElement('canvas').getContext('2d');
    function textWidth(node) {
        var cs = getComputedStyle(node);
        canvas.font = cs.fontStyle + ' ' + cs.fontWeight + ' ' + cs.fontSize + ' ' + cs.fontFamily;
        var text = cs.textTransform === 'uppercase' ? node.textContent.toUpperCase() : node.textContent;
        var spacing = parseFloat(cs.letterSpacing) || 0;
        return canvas.measureText(text).width + spacing * text.length;
    }
    function fitNames() {
        var root = getComputedStyle(wrap);
        var rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
        var indent = parseFloat(root.getPropertyValue('--indent')) * rem;
        var slot = parseFloat(root.getPropertyValue('--slot')) * rem;
        lists.forEach(function (list) {
            var widest = 0;
            Array.prototype.forEach.call(list.querySelectorAll('.cat-name > a, .cat-name > .cat-label'), function (node) {
                // A protocol with nothing under it, inside a folded item, is one of that
                // item's links and never a row.
                var li = node.closest('li');
                if (li.classList.contains('cat-leaf') && li.parentNode.classList.contains('cat-children')) return;
                var depth = parseFloat(node.parentNode.parentNode.style.getPropertyValue('--d')) || 0;
                widest = Math.max(widest, depth * indent + textWidth(node));
            });
            if (widest) list.style.setProperty('--name', Math.ceil(widest + slot + 2) + 'px');
        });
    }

    function childItems(li) {
        var ul = li.querySelector(':scope > .cat-children');
        return ul ? Array.prototype.slice.call(ul.children) : [];
    }

    // Does li or anything under it match? Records the pages of the protocols that do.
    function filter(li, terms, seen) {
        var haystack = li.getAttribute('data-search') || '';
        var self = terms.every(function (t) { return haystack.indexOf(t) >= 0; });
        var below = false;
        childItems(li).forEach(function (child) {
            if (filter(child, terms, seen)) below = true;
        });
        var link = li.querySelector(':scope > .cat-row > .cat-name > a');
        if (self && link) seen[link.getAttribute('href')] = true;
        li.hidden = !(self || below);
        // An item shown only because something below it matches is context, not a result.
        li.classList.toggle('cat-context', terms.length > 0 && !self);
        return self || below;
    }

    function apply() {
        var terms = q.value.toLowerCase().split(/\s+/).filter(Boolean);
        var list = lists.filter(function (l) { return l.getAttribute('data-view') === current; })[0];
        lists.forEach(function (l) { l.hidden = l !== list; });
        buttons.forEach(function (b) {
            b.setAttribute('aria-pressed', b.getAttribute('data-view') === current ? 'true' : 'false');
        });
        wrap.classList.toggle('cat-searching', terms.length > 0);
        var seen = {};
        Array.prototype.forEach.call(list.children, function (li) { filter(li, terms, seen); });
        Array.prototype.forEach.call(list.querySelectorAll('.cat-chips a'), function (a) {
            a.classList.toggle('cat-miss', terms.length > 0 && !seen[a.getAttribute('href')]);
        });
        var shown = Object.keys(seen).length;
        count.textContent = terms.length ? shown + ' found' : '';
        empty.hidden = shown > 0 || !terms.length;

        var params = new URLSearchParams(location.search);
        params.delete('view');
        params.delete('q');
        if (current !== 'stack') params.set('view', current);
        if (q.value) params.set('q', q.value);
        var query = params.toString();
        try {
            history.replaceState(null, '', location.pathname + (query ? '?' + query : '') + location.hash);
        } catch (e) { /* file:// pages may refuse; the view still works */ }
    }

    fetch(wrap.getAttribute('data-src'))
        .then(function (response) {
            if (!response.ok) throw new Error('HTTP ' + response.status);
            return response.json();
        })
        .then(function (data) {
            render(data);
            var initial = new URLSearchParams(location.search);
            if (initial.get('q')) q.value = initial.get('q');
            if (buttons.some(function (b) { return b.getAttribute('data-view') === initial.get('view'); })) {
                current = initial.get('view');
            }
            buttons.forEach(function (b) {
                b.addEventListener('click', function () { current = b.getAttribute('data-view'); apply(); });
            });
            q.addEventListener('input', apply);
            form.addEventListener('submit', function (event) { event.preventDefault(); });
            form.hidden = false;
            apply();
        })
        .catch(function () { /* the plain list stays */ });
})();
