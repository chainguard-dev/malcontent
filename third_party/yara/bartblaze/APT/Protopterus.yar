rule Protopterus
{
    meta:
        id = "4TpB0kZFn7vwBHzsy2FVcJ"
        fingerprint = "v1_sha256_ca3bfde6bdf64694a797f709793bc287268d403a093f70e550e67f635368a7c2"
        version = "1.0"
        date = "2026-12-03"
        modified = "2026-12-03"
        status = "RELEASED"
        sharing = "TLP:CLEAR"
        source = "BARTBLAZE"
        author = "@bartblaze"
        description = "Identifies Protopterus, an infostealer as discovered by AccessNow and Citizen Lab."
        category = "MALWARE"
        malware_type = "INFOSTEALER"
        reference_a = "https://www.accessnow.org/azerbaijan-malware/"
        reference_b = "https://citizenlab.ca/research/surfacing-malware-targeting-azerbaijani-civil-society/"

	strings:
		$tmp_a = /%s\\%s\.tmpp/
		$tmp_b = /%s\\%s\.bmtf/
		$s_hs = /--%hs--/
		$s_er = /Er__EU_E/ fullword
		$s_ivet = /IVET/ fullword
		$s_b64 = /UHJvdG9wdGVydXM=/ fullword
		$encoded_buffer = {
			53
			48 83 EC 40
		
			48 8B 1D ?? ?? ?? ??
			4C 8D 05 ?? ?? ?? ??
		
			48 BA 13 04 4C 00 09 10 0D 5D
			48 B9 0F 08 17 11 16 00 0E 09
		
			48 8B 03
			48 89 44 24 38
		
			48 B8 55 4D 0F 01 00 5C 17 0E
			48 89 54 24 28
		
			BA 18 00 00 00
			48 89 4C 24 30
			48 8D 4C 24 20
			48 89 44 24 20
		
			E8 ?? ?? ?? ??
		
			48 8B 54 24 38
			48 2B 13
		}

	condition:
		uint16(0) == 0x5A4D and (
		any of ($tmp_*) and 2 of ($s_*)
		) or $encoded_buffer
}
