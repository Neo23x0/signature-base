rule OSX_backdoor_EvilOSX_1 {
   meta:
      description = "Detects strings used in EvilOSX MacOS/OSX backdoor"
      author = "John Lambert @JohnLaTwC, modified by Tim Rauch"
      reference = "https://github.com/Marten4n6/EvilOSX, https://twitter.com/JohnLaTwC/status/966139336436498432"
      date = "2025-09-25"
      modified = "2026-12-20"
      score = 80
      id = "348d0e76-9fd6-484b-945f-e88b3a0e5574"
      hash = "a94b19bbc1ca667c866e63ca2381570f9df49ea51052e51a8555117760a5efa8"
   strings:
      $a1 = "import base64" ascii fullword
      $a2 = "b64decode" ascii fullword
      //strings present in decoded python script:

      $x1 = "EvilOSX" ascii fullword
      $x2 = "get_launch_agent_directory" ascii fullword
   condition:
      uint32(0) == 0x752f2123
      and filesize < 30720
      and 1 of ($a*)
      and 1 of ($x*)
}

rule OSX_backdoor_EvilOSX_2 {
   meta:
      description = "Detects strings used in EvilOSX MacOS/OSX backdoor"
      author = "John Lambert @JohnLaTwC, modified by Tim Rauch"
      reference = "https://github.com/Marten4n6/EvilOSX, https://twitter.com/JohnLaTwC/status/966139336436498432"
      date = "2025-09-25"
      score = 80
      id = "6940e355-53d2-51e3-afd0-13303a311e9a"
      hash = "89e5b8208daf85f549d9b7df8e2a062e47f15a5b08462a4224f73c0a6223972a"
   strings:
      $sa1 = "AHYAaQBsAE8AUwBYA" ascii wide
      $sa2 = "dmlsT1NY" ascii wide
      $sa3 = "RQB2AGkAbABPAFMAWA" ascii wide
      $sa4 = "RXZpbE9TW" ascii wide
      $sa5 = "UAdgBpAGwATwBTAFgA" ascii wide
      $sa6 = "V2aWxPU1" ascii wide
      //get_launch_agent_directory

      $sb1 = "AGUAdABfAGwAYQB1AG4AYwBoAF8AYQBnAGUAbgB0AF8AZABpAHIAZQBjAHQAbwByAHkA" ascii wide
      $sb2 = "cAZQB0AF8AbABhAHUAbgBjAGgAXwBhAGcAZQBuAHQAXwBkAGkAcgBlAGMAdABvAHIAeQ" ascii wide
      $sb3 = "dldF9sYXVuY2hfYWdlbnRfZGlyZWN0b3J5" ascii wide
      $sb4 = "Z2V0X2xhdW5jaF9hZ2VudF9kaXJlY3Rvcn" ascii wide
      $sb5 = "ZwBlAHQAXwBsAGEAdQBuAGMAaABfAGEAZwBlAG4AdABfAGQAaQByAGUAYwB0AG8AcgB5A" ascii wide
      $sb6 = "ZXRfbGF1bmNoX2FnZW50X2RpcmVjdG9ye" ascii wide
   condition:
      uint32(0) == 0x752f2123
      and filesize < 30720
      and 1 of ($sa*)
      and 1 of ($sb*)
}
