# irule_artex_detect  -  ARTEX / agentic attack framework detection for BIG-IP LTM
# Signals: ThreatDefence agentic-attack-detections (MIT), FBI PSA261205, SOCRadar, MalwareMustDie.
#
# NEEDS   HTTP profile + client SSL profile (it must see decrypted traffic).
#         Address data groups dg_artex_ioc_ip and dg_artex_allow_ip must exist first.
# MODE    0 = detect only (default)   1 = also block tier HIGH with a 403
#         MEDIUM and LOW are never blocked: shared, NAT and reassigned addresses.
# PRIVACY Query strings, cookies and tokens are never logged, only the path.

when RULE_INIT {
    set static::artx_block 0
    # Pool of syslog/SIEM servers for HSL, e.g. "/Common/pool_siem". Empty = /var/log/ltm
    set static::artx_hsl_pool ""
    # Client errors from one address in 60 s before alerting
    set static::artx_err_limit 50
    # Different tool families from one address in 1 h before alerting
    set static::artx_tool_limit 3
}

# Writes one event. Same address + reason is logged at most once a minute.
proc artx_log { ip tier reason action method host path ua status } {
    set k "artx:l:$ip:$reason:$status"
    if { [table incr $k] > 1 } { return }
    table timeout $k 60
    table lifetime $k 60
    set clean {}
    foreach v [list $host $path $ua] {
        regsub -all {[^\x20-\x7e]|["\\]} $v "_" v
        lappend clean [string range $v 0 199]
    }
    set m "ARTEX_DETECT tier=$tier reason=$reason action=$action src=$ip vs=[virtual name] method=[string range $method 0 9] status=$status host=\"[lindex $clean 0]\" path=\"[lindex $clean 1]\" ua=\"[lindex $clean 2]\""
    if { $static::artx_hsl_pool ne "" } {
        set h [HSL::open -proto UDP -pool $static::artx_hsl_pool]
        HSL::send $h "<132>$m\n"
    } else {
        log local0.warning $m
    }
}

when HTTP_REQUEST priority 100 {
    set artx_hit ""
    set artx_skip 0
    set artx_ip [IP::client_addr]
    if { [class match $artx_ip equals dg_artex_allow_ip] } {
        set artx_skip 1
        return
    }
    set artx_ua [HTTP::header value "User-Agent"]
    set artx_host [HTTP::host]
    set artx_path [HTTP::path]
    set artx_method [HTTP::method]
    set artx_tier ""
    set ual [string tolower $artx_ua]
    set uril [string tolower [HTTP::uri]]
    set auth [HTTP::header value "Authorization"]

    # --- HIGH: no legitimate use -------------------------------------------
    switch -glob -- $ual {
        "*artex*" -
        "*scopeweaver*" -
        "*spa-api-recon*" -
        "*hexstrike-*" -
        "*cyberstrikeai*" { set artx_tier high; set artx_hit framework_ua }
    }
    if { $artx_hit eq "" && ([HTTP::header exists "X-ARTX-KEY"] || [HTTP::header exists "X-ARTEX-Replay-Nonce"]) } {
        set artx_tier high; set artx_hit framework_header
    }
    if { $artx_hit eq "" } {
        switch -glob -- $uril {
            "*k=x9f3c2b7e*" -
            "*/artx_*.php*" -
            "*/zzartx*.php*" -
            "*/cl1217.jsp*" -
            "*/f1219a.jsp*" -
            "*/z1219.jsp*" { set artx_tier high; set artx_hit webshell_request }
            "*zzz-nonexistent*" -
            "*zzz_nonexistent*" -
            "*notexist-xyz*" -
            "*artex-probe-*" -
            "*artex_probe_*" -
            "*artex_write_probe*" -
            "*hexstrikexsstest123*" { set artx_tier high; set artx_hit probe_marker }
            "/.claude/*" -
            "/.config/claude/*" -
            "/.cursor/mcp*" -
            "/.vscode/mcp.json*" -
            "/.mcp.json*" -
            "/.mcp/config.json*" { set artx_tier high; set artx_hit ai_config_probe }
        }
    }
    # JWT header with "alg":"none" (case matters in base64)
    if { $artx_hit eq "" } {
        switch -glob -- "$auth [HTTP::uri]" {
            "*eyJhbGciOiJub25lI*" -
            "*eyJhbGciOiJOb25lI*" -
            "*eyJhbGciOiJOT05FI*" -
            "*eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI*" { set artx_tier high; set artx_hit jwt_alg_none }
        }
    }

    # --- MEDIUM / LOW: log only, correlate -----------------------------------
    if { $artx_hit eq "" } {
        if { $ual eq "norma/0.4" } {
            set artx_tier medium; set artx_hit norma_webfetch
        } elseif { [class match $artx_ip equals dg_artex_ioc_ip] } {
            set artx_tier medium; set artx_hit reported_ip
        }
    }

    # Several unrelated tools from one address = an agent driving a toolbox
    set fam ""
    switch -glob -- $ual {
        "*sqlmap*"           { set fam sqlmap }
        "*nuclei*"           { set fam nuclei }
        "*fuzz faster*"      { set fam ffuf }
        "*httpx*"            { set fam httpx }
        "*katana*"           { set fam katana }
        "*dalfox*"           { set fam dalfox }
        "*nmap*"             { set fam nmap }
        "*headlesschrome*"   { set fam headless }
        "curl/*"             { set fam curl }
        "python-requests/*" -
        "python-urllib/*"    { set fam python }
        "go-http-client/*"   { set fam go }
    }
    if { $fam ne "" } {
        table set -subtable "artx:t:$artx_ip" $fam 1 3600 3600
        if { [table keys -subtable "artx:t:$artx_ip" -count] >= $static::artx_tool_limit } {
            call artx_log $artx_ip medium multi_tool log $artx_method $artx_host $artx_path $artx_ua -
        }
    }

    if { $artx_hit ne "" } {
        if { $static::artx_block && $artx_tier eq "high" } {
            call artx_log $artx_ip $artx_tier $artx_hit block $artx_method $artx_host $artx_path $artx_ua 403
            HTTP::respond 403 content "Forbidden" noserver "Connection" "close"
            return
        }
    }
}

when HTTP_RESPONSE priority 100 {
    if { ![info exists artx_skip] || $artx_skip } { return }
    set st [HTTP::status]
    # The status matters: webshell_request with status=200 is an incident.
    if { $artx_hit ne "" } {
        call artx_log $artx_ip $artx_tier $artx_hit log $artx_method $artx_host $artx_path $artx_ua $st
    }
    # Enumeration: many client errors from one address
    switch -- $st {
        400 - 401 - 403 - 404 - 405 {
            set k "artx:e:$artx_ip"
            set n [table incr $k]
            if { $n == 1 } { table timeout $k 60; table lifetime $k 60 }
            if { $n == $static::artx_err_limit } {
                call artx_log $artx_ip low error_burst log $artx_method $artx_host $artx_path $artx_ua $st
            }
        }
    }
}
