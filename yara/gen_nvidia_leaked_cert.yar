
import "pe"

rule SUSP_NVIDIA_LAPSUS_Leak_Compromised_Cert_Mar22_1 {
   meta:
      description = "Detects a binary signed with the leaked NVIDIA certifcate and compiled after March 1st 2022"
      author = "Florian Roth (Nextron Systems)"
      date = "2022-03-03"
      modified = "2026-12-21"
      score = 70
      reference = "https://twitter.com/cyb3rops/status/1499514240008437762"
      id = "8bc7460f-a1c4-5157-8c2d-34d3a6c9c7e9"
   strings:
      $s1 = "VeriSign Class 3 Code Signing 2010 CA" ascii  /* certificate issuer */

      $op1 = { 43 BB 43 7D 60 98 66 28 6D D8 39 E1 D0 03 09 F5 }  /* certificate serial */
   condition:
      uint16(0) == 0x5a4d
      and filesize < 100MB
      and pe.number_of_signatures > 0
      and pe.timestamp > 1646092800
      and $s1
      and $op1 in (filesize - 50000..filesize)
}
