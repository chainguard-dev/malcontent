rule SalatStealer
{
    meta:
        id = "7S4WJhdvX42T4uCHkK1uYV"
        fingerprint = "v1_sha256_0214272b8930eee6de59ad8034ac67a03c2bad529addcb8c9b297e87ddae304b"
        version = "1.0"
        date = "2026-12-03"
        modified = "2026-12-03"
        status = "RELEASED"
        sharing = "TLP:CLEAR"
        source = "BARTBLAZE"
        author = "@bartblaze"
        description = "Identifies Salat, a simple infostealer written in GO."
        category = "MALWARE"
        malware_type = "INFOSTEALER"
        hash = "4a5597997248146636fa55423941d2a15029b7c953e46b4c716759332587d72d"
        reference_a = "https://malpedia.caad.fkie.fraunhofer.de/details/win.salatstealer"

	strings:
		$screenshot = /salat\/screenshot/
		$sets_go = /salat\/sets\.go/
		$task_go = /salat\/task\.go/
		$tsc_go = /salat\/tsc\.go/

	condition:
		uint16(0) == 0x5A4D and any of them
}
