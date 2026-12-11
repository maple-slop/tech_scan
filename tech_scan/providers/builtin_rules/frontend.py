from __future__ import annotations

from tech_scan.models import DIM_FRONTEND

from .common import (
    Rule,
    any_detector,
    body_detector,
    global_detector,
    header_detector,
    meta_detector,
    script_body_detector,
    script_url_detector,
)


RULES = [
    Rule(
        "React",
        DIM_FRONTEND,
        80,
        body_detector(r"data-reactroot|react-dom", "react html marker"),
    ),
    Rule(
        "React",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"react-dom|React\.createElement|ReactDOM\.render", "script body"
        ),
    ),
    Rule(
        "React",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"Symbol\.for\([\"']react\.(?:transitional\.)?element[\"']\)",
            "script body",
            case_sensitive=True,
        ),
    ),
    Rule(
        "React",
        DIM_FRONTEND,
        70,
        script_url_detector(
            r"(?:^|[/@-])react(?:-dom)?(?:\.production|\.development)?(?:\.min)?\.js"
        ),
    ),
    Rule(
        "React",
        DIM_FRONTEND,
        75,
        global_detector(r"^React(?:DOM)?$", case_sensitive=True),
    ),
    Rule(
        "Vue.js",
        DIM_FRONTEND,
        80,
        body_detector(r"data-v-[a-f0-9]{6,8}|__vue__", "vue html marker"),
    ),
    Rule(
        "Vue.js",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"Vue\.config|Vue\.component|__VUE__|\.__vue__\s*=|\.__vue_app__\s*=",
            "script body",
            case_sensitive=True,
        ),
    ),
    Rule(
        "Vue.js",
        DIM_FRONTEND,
        70,
        script_url_detector(
            r"(?:^|[/@-])vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js"
        ),
    ),
    Rule("Vue.js", DIM_FRONTEND, 75, global_detector(r"^Vue$", case_sensitive=True)),
    Rule(
        "Preact",
        DIM_FRONTEND,
        80,
        body_detector(
            r"\bpreact/(?:hooks|compat|jsx-runtime)\b|@preact/|preact-render-to-string",
            "preact package marker",
        ),
    ),
    Rule(
        "Preact",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"\bpreact/(?:hooks|compat|jsx-runtime)\b|@preact/|__PREACT_DEVTOOLS__",
            "script body",
        ),
    ),
    Rule(
        "Preact",
        DIM_FRONTEND,
        70,
        script_url_detector(r"(?:^|[/@-])preact(?:[.-]|/)|@preact/"),
    ),
    Rule(
        "Preact",
        DIM_FRONTEND,
        75,
        global_detector(r"^(?:preact|__PREACT_DEVTOOLS__)$", case_sensitive=True),
    ),
    Rule(
        "SolidJS",
        DIM_FRONTEND,
        80,
        body_detector(r"\bsolid-js/(?:web|store|html)\b|data-hk=", "solidjs marker"),
    ),
    Rule(
        "SolidJS",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"\bsolid-js(?:/(?:web|store|html))?\b|_\$HY\b|_\$PROXY\b", "script body"
        ),
    ),
    Rule(
        "SolidJS",
        DIM_FRONTEND,
        70,
        script_url_detector(r"(?:^|[/@-])solid-js(?:[./-]|$)"),
    ),
    Rule(
        "SolidJS",
        DIM_FRONTEND,
        75,
        global_detector(r"^(?:Solid|_\$HY|_\$PROXY)$", case_sensitive=True),
    ),
    Rule(
        "Angular",
        DIM_FRONTEND,
        80,
        body_detector(
            r"<[^>]+\sng-version(?:[\s=>]|$)", "angular html attribute marker"
        ),
    ),
    Rule(
        "Angular",
        DIM_FRONTEND,
        75,
        script_body_detector(
            r"@angular/core|\bng\.core\b|platformBrowserDynamic", "script body"
        ),
    ),
    Rule(
        "Angular",
        DIM_FRONTEND,
        75,
        script_body_detector(
            r"_ngcontent-|_nghost-|ɵɵdefineComponent|ɵcmp|ɵmod",
            "script body",
            case_sensitive=True,
        ),
    ),
    Rule(
        "Angular", DIM_FRONTEND, 75, global_detector(r"^Angular$", case_sensitive=True)
    ),
    Rule(
        "AngularJS",
        DIM_FRONTEND,
        85,
        body_detector(
            r"<(?:div|html)[^>]+(?:data-)?ng-app\s*=|<ng-app(?:[\s>/]|$)",
            "angularjs marker",
        ),
    ),
    Rule(
        "AngularJS",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"angular\.module\s*\(|angular\.element\s*\(", "script body"
        ),
    ),
    Rule(
        "AngularJS",
        DIM_FRONTEND,
        70,
        script_url_detector(r"(?:^|[/@-])angular(?:\.min)?\.js"),
    ),
    Rule(
        "AngularJS",
        DIM_FRONTEND,
        75,
        global_detector(r"^angular$", case_sensitive=True),
    ),
    Rule(
        "Alpine.js",
        DIM_FRONTEND,
        80,
        body_detector(r"<[^>]+\sx-data(?:[\s=>]|$)", "alpine marker"),
    ),
    Rule(
        "Alpine.js",
        DIM_FRONTEND,
        70,
        script_body_detector(r"Alpine\.(?:data|store)\s*\(", "script body"),
    ),
    Rule(
        "Alpine.js",
        DIM_FRONTEND,
        70,
        script_url_detector(r"(?:^|[/@-])alpine(?:\.min)?\.js"),
    ),
    Rule(
        "Alpine.js", DIM_FRONTEND, 75, global_detector(r"^Alpine$", case_sensitive=True)
    ),
    Rule(
        "Astro",
        DIM_FRONTEND,
        90,
        meta_detector("generator", r"^astro\s+v?[\d.]+", "astro generator meta"),
    ),
    Rule(
        "Astro",
        DIM_FRONTEND,
        85,
        any_detector(
            body_detector(r"astro-island|data-astro-cid-|/_astro/", "astro marker"),
            script_url_detector(r"/_astro/"),
        ),
    ),
    Rule("Astro", DIM_FRONTEND, 75, global_detector(r"^Astro$", case_sensitive=True)),
    Rule(
        "Stimulus",
        DIM_FRONTEND,
        65,
        body_detector(r"<[^>]+\sdata-controller=", "stimulus controller marker"),
    ),
    Rule(
        "htmx",
        DIM_FRONTEND,
        80,
        body_detector(
            r"<[^>]+\shx-[a-z-]+=|htmx(?:\.min)?\.js|htmx\.org@", "htmx html marker"
        ),
    ),
    Rule(
        "htmx",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"htmx\.defineExtension|htmx\.process|htmx\.org@", "script body"
        ),
    ),
    Rule(
        "htmx", DIM_FRONTEND, 70, script_url_detector(r"(?:^|[/@-])htmx(?:\.min)?\.js")
    ),
    Rule("htmx", DIM_FRONTEND, 75, global_detector(r"^htmx$", case_sensitive=True)),
    Rule(
        "Qwik",
        DIM_FRONTEND,
        90,
        body_detector(
            r"\sq:(?:render|container|version|base|manifest-hash|instance)=",
            "qwik html attribute marker",
        ),
    ),
    Rule(
        "Qwik",
        DIM_FRONTEND,
        75,
        script_body_detector(r"_qwikjson_|qRuntimeQrl|q:container", "script body"),
    ),
    Rule(
        "Qwik",
        DIM_FRONTEND,
        75,
        script_url_detector(
            r"/build/q-[A-Za-z0-9_-]+\.js|@builder\.io/qwik|(?:^|[/@-])qwik(?:\.min)?\.js"
        ),
    ),
    Rule(
        "Qwik",
        DIM_FRONTEND,
        75,
        global_detector(r"^(?:Qwik|qwik)$", case_sensitive=True),
    ),
    Rule(
        "Polymer",
        DIM_FRONTEND,
        80,
        body_detector(r"<polymer-[^>]+|/polymer\.html", "polymer marker"),
    ),
    Rule(
        "Polymer",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"Polymer\(|Polymer\.Element", "script body", case_sensitive=True
        ),
    ),
    Rule("Polymer", DIM_FRONTEND, 70, script_url_detector(r"(?:^|[/@-])polymer\.js")),
    Rule(
        "Polymer", DIM_FRONTEND, 75, global_detector(r"^Polymer$", case_sensitive=True)
    ),
    Rule("Svelte", DIM_FRONTEND, 75, body_detector(r"__svelte", "svelte marker")),
    Rule(
        "Svelte",
        DIM_FRONTEND,
        70,
        script_body_detector(r"__svelte|svelte/internal", "script body"),
    ),
    Rule("Svelte", DIM_FRONTEND, 75, global_detector(r"^Svelte$", case_sensitive=True)),
    Rule(
        "SvelteKit",
        DIM_FRONTEND,
        90,
        meta_detector("generator", r"sveltekit", "sveltekit generator meta"),
    ),
    Rule(
        "SvelteKit",
        DIM_FRONTEND,
        85,
        any_detector(
            body_detector(r"/_app/immutable/|data-sveltekit-", "sveltekit marker"),
            script_url_detector(r"/_app/immutable/"),
        ),
    ),
    Rule(
        "Next.js",
        DIM_FRONTEND,
        90,
        any_detector(
            header_detector("x-powered-by", r"\bnext\.js\b"),
            body_detector(r"/_next/|__NEXT_DATA__|window\.__NEXT", "next.js marker"),
            script_url_detector(r"/_next/"),
        ),
    ),
    Rule(
        "Next.js",
        DIM_FRONTEND,
        80,
        script_body_detector(
            r"self\.__BUILD_MANIFEST|self\.__next_f|__NEXT_REGISTER_PAGE__",
            "script body",
            same_site_only=True,
        ),
    ),
    Rule(
        "Next.js",
        DIM_FRONTEND,
        70,
        script_body_detector(r"next/dist", "script body", same_site_only=True),
    ),
    Rule("Next.js", DIM_FRONTEND, 75, global_detector(r"__NEXT")),
    Rule(
        "Nuxt",
        DIM_FRONTEND,
        90,
        any_detector(
            body_detector(r"/_nuxt/|__NUXT__|window\.__NUXT", "nuxt marker"),
            script_url_detector(r"/_nuxt/"),
        ),
    ),
    Rule(
        "Nuxt",
        DIM_FRONTEND,
        80,
        script_body_detector(r"__NUXT__", "script body", same_site_only=True),
    ),
    Rule(
        "Nuxt",
        DIM_FRONTEND,
        70,
        script_body_detector(r"nuxt\.config", "script body", same_site_only=True),
    ),
    Rule("Nuxt", DIM_FRONTEND, 75, global_detector(r"__NUXT")),
    Rule(
        "Remix",
        DIM_FRONTEND,
        80,
        any_detector(
            body_detector(
                r"__remixContext|id=[\"']rmx-data[\"']|@remix-run", "remix marker"
            ),
            global_detector(r"^__remixContext$", case_sensitive=True),
        ),
    ),
    Rule(
        "Remix",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"__remixContext|@remix-run", "script body", same_site_only=True
        ),
    ),
    Rule(
        "Gatsby",
        DIM_FRONTEND,
        85,
        body_detector(
            r"___gatsby|gatsby-browser|gatsby-focus-wrapper", "gatsby marker"
        ),
    ),
    Rule(
        "Gatsby",
        DIM_FRONTEND,
        75,
        script_url_detector(r"gatsby-(?:browser|app)|/page-data/"),
    ),
    Rule(
        "Gatsby",
        DIM_FRONTEND,
        70,
        script_body_detector(
            r"___gatsby|gatsby-browser|webpackJsonp[^\n]{0,80}gatsby",
            "script body",
            same_site_only=True,
        ),
    ),
    Rule(
        "jQuery",
        DIM_FRONTEND,
        75,
        script_url_detector(
            r"(?:^|[/@-])jquery(?:-[0-9.]+)?(?:\.slim)?(?:\.min)?(?:[.-][a-f0-9]{8,})?\.js(?:[?#]|$)"
        ),
    ),
    Rule(
        "jQuery",
        DIM_FRONTEND,
        65,
        script_body_detector(
            r"/\*!\s*jQuery\s+v?\d|jQuery\s*=\s*function",
            "script body",
            case_sensitive=True,
        ),
    ),
    Rule("jQuery", DIM_FRONTEND, 75, global_detector(r"^jQuery$", case_sensitive=True)),
]
