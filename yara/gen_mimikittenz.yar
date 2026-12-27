/*
	Yara Rule Set
	Author: Florian Roth
	Date: 2016-07-19
	Identifier: Mimikittenz
*/

/* Rule Set ----------------------------------------------------------------- */

rule Invoke_mimikittenz {
	meta:
		description = "Detects Mimikittenz - file Invoke-mimikittenz.ps1"
		license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
		author = "Florian Roth (Nextron Systems)"
		reference = "https://github.com/putterpanda/mimikittenz"
		date = "2016-07-19"
    modified = "2026-12-27"
		score = 90
		hash1 = "14e2f70470396a18c27debb419a4f4063c2ad5b6976f429d47f55e31066a5e6a"
		id = "6dcf3d0a-302b-520c-97c6-fd843c8a25b9"
	strings:
      $x1 = "4pSA4pSA4pSA4paQ4paA4paE4pSA4pSA4pSA4pSA4pSA4pSA4paE4paA4paM4pSA4pSA4pSA4paE4paE4paE4paE4paE4" ascii
      $x2 = "Author: Jamieson O'Reilly (https://au.linkedin.com" ascii fullword
      $x3 = "32}&pw=.{1,16}&Login=\")" ascii fullword

      /* encoded ASCII art */
      $xe1 = "NHBTQTRwU0E0cFNBNHBhUTRwYUE0cGFFNHBTQTRwU0E0cFNBNHBTQTRwU0E0cFNBNHBhRTRwYUE0cGFNNHBTQTRwU0E0cFNBNHBhRTRwYUU0cGFFNHBhRTRwYUU0"
      $xe2 = "RwU0E0cFNBNHBTQTRwYVE0cGFBNHBhRTRwU0E0cFNBNHBTQTRwU0E0cFNBNHBTQTRwYUU0cGFBNHBhTTRwU0E0cFNBNHBTQTRwYUU0cGFFNHBhRTRwYUU0cGFFN"
      $xe3 = "0cFNBNHBTQTRwU0E0cGFRNHBhQTRwYUU0cFNBNHBTQTRwU0E0cFNBNHBTQTRwU0E0cGFFNHBhQTRwYU00cFNBNHBTQTRwU0E0cGFFNHBhRTRwYUU0cGFFNHBhRT"
      /* encoded $inmem.ReferencedAssemblies.AddRange($(@( */
      $xe4 = "JGlubWVtLlJlZmVyZW5jZWRBc3NlbWJsaWVzLkFkZFJhbmdlKCQoQC"
      $xe5 = "Rpbm1lbS5SZWZlcmVuY2VkQXNzZW1ibGllcy5BZGRSYW5nZSgkKEAo"
      $xe6 = "kaW5tZW0uUmVmZXJlbmNlZEFzc2VtYmxpZXMuQWRkUmFuZ2UoJChAK"
      $xe7 = "JABpAG4AbQBlAG0ALgBSAGUAZgBlAHIAZQBuAGMAZQBkAEEAcwBzAGUAbQBiAGwAaQBlAHMALgBBAGQAZABSAGEAbgBnAGUAKAAkACgAQAAoA"
      $xe8 = "QAaQBuAG0AZQBtAC4AUgBlAGYAZQByAGUAbgBjAGUAZABBAHMAcwBlAG0AYgBsAGkAZQBzAC4AQQBkAGQAUgBhAG4AZwBlACgAJAAoAEAAKA"
      $xe9 = "kAGkAbgBtAGUAbQAuAFIAZQBmAGUAcgBlAG4AYwBlAGQAQQBzAHMAZQBtAGIAbABpAGUAcwAuAEEAZABkAFIAYQBuAGcAZQAoACQAKABAACgA"

      $s1 = "PROCESS_ALL_ACCESS = PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_SET_SESSIONID | PROCESS_VM_OPERATION |" ascii fullword
      $s2 = "$inmem.ReferencedAssemblies.AddRange($(@(\"System.dll\"" ascii fullword
      $s3 = "XVERBOSE(L\"VirtualQueryEx error %d\\n\", GetLastError());" ascii fullword
      $s4 = "[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($asciiart))" ascii fullword
   condition:
      filesize < 7MB and (
         1 of ($x*)
         or 2 of them
      ) or 3 of them
}
