rule Generic_GO_Infostealer
{
    meta:
        id = "5EPadyeuc3EWoUlThU42UL"
        fingerprint = "v1_sha256_023accb55144880303a6c87cba590a7cfc03356eaea4a1ada4ec4d4e273571e7"
        version = "1.0"
        date = "2026-12-03"
        modified = "2026-12-03"
        status = "RELEASED"
        sharing = "TLP:CLEAR"
        source = "BARTBLAZE"
        author = "@bartblaze"
        description = "Identifies generic infostealers written in GO."
        category = "MALWARE"
        malware_type = "INFOSTEALER"
        hash = "4a5597997248146636fa55423941d2a15029b7c953e46b4c716759332587d72d"
        reference_a = "https://malpedia.caad.fkie.fraunhofer.de/details/win.salatstealer"

	strings:
		$go = /Go build ID:/
	
		$cmd_GetHWID = /main\.GetHWID/
		$cmd_GetHWID2 = /main\.GetHWID2/
		$cmd_Steal = /main\.Steal/
		$cmd_Suicide = /main\.Suicide/
		$cmd_c2Server = /main\.c2Server/
		$cmd_executeCommand = /main\.executeCommand/
		$cmd_getActiveWin = /main\.getActiveWin/
		$cmd_getChromeAutofils = /main\.getChromeAutofils/
		$cmd_getChromeCookies = /main\.getChromeCookies/
		$cmd_getChromeLogins = /main\.getChromeLogins/
		$cmd_getChromeToken = /main\.getChromeToken/
		$cmd_getClipboardText = /main\.getClipboardText/
		$cmd_getDevices = /main\.getDevices/
		$cmd_getDiscord = /main\.getDiscord/
		$cmd_getDrives = /main\.getDrives/
		$cmd_getGeckoCookies = /main\.getGeckoCookies/
		$cmd_getGeckoLogins = /main\.getGeckoLogins/
		$cmd_getMics = /main\.getMics/
		$cmd_getScreen = /main\.getScreen/
		$cmd_getSteams = /main\.getSteams/
		$cmd_getWebcams = /main\.getWebcams/
		$cmd_keyPressCallback = /main\.keyPressCallback/
		$cmd_klog = /main\.klog/
		$cmd_runKeylogger = /main\.runKeylogger/
		$cmd_screenStream = /main\.screenStream/
		$cmd_selfDelete = /main\.selfDelete/
		$cmd_sendScreen = /main\.sendScreen/
		$cmd_shellCommand = /main\.shellCommand/
		$cmd_startKeylogger = /main\.startKeylogger/
		$cmd_stopKeylogger = /main\.stopKeylogger/

	condition:
		uint16(0) == 0x5A4D and $go and 15 of ($cmd_*)
}

