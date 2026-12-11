from __future__ import annotations

from tech_scan.models import DIM_CDN_WAF_SERVER

from .common import Rule, cookie_name_detector, header_detector


RULES = [
    Rule(
        "Cloudflare", DIM_CDN_WAF_SERVER, 95, header_detector("server", r"cloudflare")
    ),
    Rule("Cloudflare", DIM_CDN_WAF_SERVER, 90, header_detector("cf-ray", r".+")),
    Rule(
        "Akamai", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"akamai(?:ghost)?")
    ),
    Rule("Akamai", DIM_CDN_WAF_SERVER, 80, header_detector("x-akamai", r".+")),
    Rule(
        "Akamai", DIM_CDN_WAF_SERVER, 90, header_detector("x-akamai-transformed", r".+")
    ),
    Rule("Akamai", DIM_CDN_WAF_SERVER, 90, header_detector("akamai-grn", r".+")),
    Rule(
        "Akamai",
        DIM_CDN_WAF_SERVER,
        85,
        cookie_name_detector(r"^AKA_A2$", case_sensitive=True),
    ),
    Rule(
        "Akamai Bot Manager",
        DIM_CDN_WAF_SERVER,
        90,
        cookie_name_detector(r"^(?:bm_sz|_abck|ak_bmsc|bm_sv)$", case_sensitive=True),
    ),
    Rule("Fastly", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"fastly")),
    Rule("Fastly", DIM_CDN_WAF_SERVER, 90, header_detector("fastly-restarts", r".+")),
    Rule(
        "Fastly",
        DIM_CDN_WAF_SERVER,
        85,
        header_detector(
            "x-served-by", r"\bcache-[a-z0-9-]+-[A-Z]{3}\b", case_sensitive=True
        ),
    ),
    Rule(
        "Fastly",
        DIM_CDN_WAF_SERVER,
        80,
        header_detector("x-timer", r"^S\d+\.\d+,VS\d+,VE\d+", case_sensitive=True),
    ),
    Rule(
        "Vercel", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^(now|vercel)$")
    ),
    Rule("Vercel", DIM_CDN_WAF_SERVER, 90, header_detector("x-vercel-id", r".+")),
    Rule("Vercel", DIM_CDN_WAF_SERVER, 85, header_detector("x-vercel-cache", r".+")),
    Rule("Vercel", DIM_CDN_WAF_SERVER, 85, header_detector("x-now-trace", r".+")),
    Rule("Netlify", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^netlify")),
    Rule("Netlify", DIM_CDN_WAF_SERVER, 90, header_detector("x-nf-request-id", r".+")),
    Rule("Heroku", DIM_CDN_WAF_SERVER, 85, header_detector("via", r"[\d.-]+ vegur$")),
    Rule(
        "AWS CloudFront",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("server", r"cloudfront"),
    ),
    Rule(
        "AWS CloudFront", DIM_CDN_WAF_SERVER, 90, header_detector("x-amz-cf-id", r".+")
    ),
    Rule(
        "AWS CloudFront",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("via", r"cloudfront\.net\s*\(cloudfront\)"),
    ),
    Rule("Amazon S3", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^amazons3$")),
    Rule("Amazon S3", DIM_CDN_WAF_SERVER, 80, header_detector("x-amz-id-2", r".+")),
    Rule(
        "Amazon S3",
        DIM_CDN_WAF_SERVER,
        85,
        header_detector("x-amz-bucket-region", r".+"),
    ),
    Rule(
        "Amazon S3",
        DIM_CDN_WAF_SERVER,
        75,
        header_detector("x-amz-server-side-encryption", r".+"),
    ),
    Rule("Amazon ELB", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^awselb/")),
    Rule(
        "Amazon ELB",
        DIM_CDN_WAF_SERVER,
        85,
        cookie_name_detector(
            r"^AWS(?:ALB(?:CORS|AuthNonce)?|ELB(?:CORS)?)$", case_sensitive=True
        ),
    ),
    Rule(
        "Amazon API Gateway",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("x-amz-apigw-id", r".+"),
    ),
    Rule(
        "Amazon API Gateway",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("apigw-requestid", r".+"),
    ),
    Rule(
        "AWS WAF", DIM_CDN_WAF_SERVER, 90, header_detector("x-amzn-waf-action", r".+")
    ),
    Rule(
        "Google Cloud CDN",
        DIM_CDN_WAF_SERVER,
        80,
        header_detector("via", r"(?:^|,\s*)1\.1\s+google(?:\s|$|,)"),
    ),
    Rule(
        "Azure Front Door",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("x-azure-ref", r".+"),
    ),
    Rule(
        "Azure Application Gateway",
        DIM_CDN_WAF_SERVER,
        90,
        cookie_name_detector(
            r"^ApplicationGatewayAffinity(?:CORS)?$", case_sensitive=True
        ),
    ),
    Rule("Pantheon", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^pantheon$")),
    Rule(
        "Pantheon",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("x-pantheon-styx-hostname", r".+"),
    ),
    Rule("Kasada", DIM_CDN_WAF_SERVER, 90, header_detector("x-kpsdk-ct", r".+")),
    Rule("Kasada", DIM_CDN_WAF_SERVER, 90, header_detector("x-kpsdk-r", r".+")),
    Rule(
        "Kasada",
        DIM_CDN_WAF_SERVER,
        85,
        cookie_name_detector(r"^KP_UIDz(?:-|$)", case_sensitive=True),
    ),
    Rule(
        "Citrix NetScaler",
        DIM_CDN_WAF_SERVER,
        85,
        cookie_name_detector(
            r"^NSC_(?:ESNS|TMAA|TMAS|TEMP|PERM|USER|AAAC|[A-Za-z0-9_-]{8,})$",
            case_sensitive=True,
        ),
    ),
    Rule(
        "Salesforce Edge",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("server", r"^sfdcedge$"),
    ),
    Rule(
        "Salesforce Edge",
        DIM_CDN_WAF_SERVER,
        85,
        header_detector("x-sfdc-edge-cache", r".+"),
    ),
    Rule("Varnish", DIM_CDN_WAF_SERVER, 85, header_detector("via", r"varnish")),
    Rule("nginx", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"nginx")),
    Rule("OpenResty", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"openresty")),
    Rule("Tengine", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"tengine")),
    Rule("Apache", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"apache")),
    Rule(
        "Microsoft IIS",
        DIM_CDN_WAF_SERVER,
        95,
        header_detector("server", r"\b(?:microsoft-)?iis\b"),
    ),
    Rule("LiteSpeed", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"litespeed")),
    Rule(
        "LiteSpeed Cache",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("x-litespeed-cache", r".+"),
    ),
    Rule(
        "LiteSpeed Cache",
        DIM_CDN_WAF_SERVER,
        85,
        header_detector("x-turbo-charged-by", r"litespeed"),
    ),
    Rule("Caddy", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^caddy$")),
    Rule(
        "Caddy",
        DIM_CDN_WAF_SERVER,
        85,
        header_detector("via", r"(?:^|,\s*)[\d.]+\s+caddy(?:\s|$|,)"),
    ),
    Rule(
        "lighttpd",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("server", r"lighttpd|lighty"),
    ),
    Rule("Envoy", DIM_CDN_WAF_SERVER, 85, header_detector("server", r"envoy")),
    Rule(
        "Envoy",
        DIM_CDN_WAF_SERVER,
        85,
        header_detector("x-envoy-upstream-service-time", r"^\d+$"),
    ),
    Rule("HAProxy", DIM_CDN_WAF_SERVER, 80, header_detector("server", r"haproxy")),
    Rule("gunicorn", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"gunicorn")),
    Rule("Werkzeug", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"werkzeug")),
    Rule("CherryPy", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"cherrypy")),
    Rule("WebLogic", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"weblogic")),
    Rule("OpenGSE", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^gse$")),
    Rule("Imperva", DIM_CDN_WAF_SERVER, 90, header_detector("x-cdn", r"^imperva")),
    Rule("Imperva", DIM_CDN_WAF_SERVER, 90, header_detector("x-iinfo", r".+")),
    Rule("F5 BIG-IP", DIM_CDN_WAF_SERVER, 90, header_detector("server", r"^big-?ip$")),
    Rule(
        "F5 BIG-IP",
        DIM_CDN_WAF_SERVER,
        90,
        cookie_name_detector(
            r"(lastmrh_session|mrhsession|bigipserver|f5_fullwt|f5_st)"
        ),
    ),
    Rule(
        "F5 BIG-IP",
        DIM_CDN_WAF_SERVER,
        85,
        cookie_name_detector(r"^f5_\d+_\d+_\d+_\d+_\d+$"),
    ),
    Rule(
        "Phusion Passenger",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("server", r"phusion passenger"),
    ),
    Rule(
        "Phusion Passenger",
        DIM_CDN_WAF_SERVER,
        90,
        header_detector("x-powered-by", r"phusion passenger(?:\(r\))?"),
    ),
]
