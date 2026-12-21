rule Dexter_Malware {
	meta:
		description = "Detects the Dexter Trojan/Agent http://goo.gl/oBvy8b"
		license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
		author = "Florian Roth (Nextron Systems)"
		reference = "http://goo.gl/oBvy8b"
		date = "2015/02/10"
    modified = "2026-12-21"
		score = 70
		id = "8be328ec-ba29-50ba-8d35-e2c4dfcae45e"
	strings:
      $s1 = "%s\\%s\\%s.exe" wide fullword
      $s2 = "Sun Java Security Plugin" wide fullword
      $s3 = "\\Internet Explorer\\iexplore.exe" wide
      $s4 = "/w19218317418621031041543/gateway.php" ascii fullword
   condition:
      uint16(0) == 0x5a4d
      and filesize < 5MB
      and all of them
}