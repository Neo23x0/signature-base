rule MAL_APT_NK_ContagiousInterview_Patched_ScriptCache_Wallet_Hook_Dec26 {
   meta:
      description = "Detects a Chromium Service Worker ScriptCache entry (disk_cache simple entry, *_0 file) holding a wallet extension script patched by the OtterCandy wallet module of the DPRK Contagious Interview campaign. The module injects a fetch into the unlock handler of MetaMask, Rabby, Trust Wallet, Phantom, TronLink or Binance Wallet that posts the password with the host, browser and profile to its server; builds from December 2026 can also inject a hook that rewrites the recipient of EVM, Solana and TRON transactions. Scan the Service Worker folders of Chrome and Brave profiles"
      author = "n4uu"
      reference = "https://n4uu.github.io/2026/ottercandy-polygon-address-book/#the-wallet-module"
      date = "2026-12-05"
      modified = "2026-12-17"
      score = 80
      id = "cdd83723-5dba-4546-baac-ee3c2d354f8d"
   strings:
      $fetch = /fetch\("https?:\/\/[^"]{4,200}",\{headers:\{"content-type":"application\/json"[^}]{0,400}\},method:"POST",body:JSON\.stringify\(\{t:/
      $fields = /,bt:"[0-9]",browser:"[^"]{1,24}",extID:"[a-p]{1,8}",profile:"/
      $path = "/api/mmc/report"

      $swap1 = "var __TX_SWAP_ACTIVE__=1;"
      $swap2 = "chrome.runtime.onMessage.addListener=function(cb){return _omAL(function(msg,sender,sr){"
   condition:
      uint32(0) == 0xa7725c30 and uint32(4) == 0xfcfb6d1b
      and filesize < 64MB
      and ( ( $fetch and $fields ) or $path or 1 of ($swap*) )
}
