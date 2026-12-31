private rule sensitive_log_files {
  strings:
    $wtmp     = /\/var\/log\/wtmp/
    $secure   = /\/var\/log\/secure/
    $cron     = /\/var\/log\/cron/
    $iptables = /\/var\/log\/iptables\.log/
    $auth     = /\/var\/log\/auth\.log/
    $cron_log = /\/var\/log\/cron\.log/
    $httpd    = /\/var\/log\/httpd/
    $syslog   = /\/var\/log\/syslog/
    $btmp     = /\/var\/log\/btmp/
    $lastlog  = /\/var\/log\/lastlog/
    $run_log  = /\/run\/log\//
    $mail_log = /\/var\/spool\/mail\/root/

  condition:
    filesize < 16KB and 2 of them
}

rule echo_log_wiper: critical {
  meta:
    description = "overwrites critical system logs"

  strings:
    $var_spool = /echo.{0,4}\> {0,2}\/var\/spool\/mail\/root/
    $var_log   = /echo.{0,4}\> {0,2}\/var\/log\/\w{0,8}/

    // Creating an absent login-accounting file inside an existence guard (as
    // Debian/Ubuntu base-files.postinst does) does not overwrite existing logs.
    // Each pattern names the same path on both sides (yara-x has no
    // backreferences) and contains exactly one $var_log match so it cancels
    // only its own occurrence.
    $not_create_wtmp    = /(^|^\n|[^\\]\n)[ \t]{0,16}if[ \t]+\[[ \t]+![ \t]+-[fe][ \t]+(\/var\/log\/wtmp|"\/var\/log\/wtmp")[ \t]+\]([ \t]*;[ \t]*|[ \t]*\r?\n[ \t]{0,16})then([ \t]*\r?\n[ \t]{0,16}|[ \t]+)echo -n ?> {0,2}\/var\/log\/wtmp[ \t]*(\r?\n|$|;[ \t]*fi[ \t]*(\r?\n|;|$))/ private
    $not_create_btmp    = /(^|^\n|[^\\]\n)[ \t]{0,16}if[ \t]+\[[ \t]+![ \t]+-[fe][ \t]+(\/var\/log\/btmp|"\/var\/log\/btmp")[ \t]+\]([ \t]*;[ \t]*|[ \t]*\r?\n[ \t]{0,16})then([ \t]*\r?\n[ \t]{0,16}|[ \t]+)echo -n ?> {0,2}\/var\/log\/btmp[ \t]*(\r?\n|$|;[ \t]*fi[ \t]*(\r?\n|;|$))/ private
    $not_create_lastlog = /(^|^\n|[^\\]\n)[ \t]{0,16}if[ \t]+\[[ \t]+![ \t]+-[fe][ \t]+(\/var\/log\/lastlog|"\/var\/log\/lastlog")[ \t]+\]([ \t]*;[ \t]*|[ \t]*\r?\n[ \t]{0,16})then([ \t]*\r?\n[ \t]{0,16}|[ \t]+)echo -n ?> {0,2}\/var\/log\/lastlog[ \t]*(\r?\n|$|;[ \t]*fi[ \t]*(\r?\n|;|$))/ private

  condition:
    filesize < 16KB and sensitive_log_files and
    ($var_spool or ($var_log and #var_log > #not_create_wtmp + #not_create_btmp + #not_create_lastlog))
}

rule log_remover: critical {
  meta:
    description = "overwrites critical system logs"

  strings:
    $var_spool = /rm {1,2}-{0,4}\/var\/spool\/mail\/root/
    $var_log   = /rm {1,2}-{0,4}\/var\/log\/\w{0,8}/

  condition:
    filesize < 16KB and sensitive_log_files and any of them
}
