# Desktop icons

Real Windows icons extracted from Windows DLL resources
(source collection: Eggy115/Icons on GitHub), converted from .ico to PNG at 16px and 32px.
`js/core/icons.js` references `<key>-32.png` inside an `<svg>` wrapper so existing CSS sizing applies.
The Vite plugin in `host/vite.config.ts` emits this folder to `dist/assets/icons/` on build
and serves it in dev/preview, so the relative path `assets/icons/<key>-32.png` works everywhere.

Notes: no dedicated Server Manager / GPMC / DNS / DHCP / ADUC DLL icons exist in the source
collection, so the closest authentic Windows icons are used (scroll, globe, servers), and
Server Manager / ADUC are composites of authentic icons in the shape of the real ones
(blue-lit server cabinet with a dashboard panel badge; blue directory book with a user
badge). AD object icons are the classic dsuiext set that ADUC itself uses.

| Key | Source |
| --- | --- |
| adComputer | dsuiext/dsuiext_4097.ico |
| adGroup | dsuiext/dsuiext_4108.ico |
| adUser | dsuiext/dsuiext_4099.ico |
| adUserDisabled | dsuiext/dsuiext_4136.ico |
| adapter | netshell/netshell_112.ico |
| auditSuccess | SHELL32/shell32_194.ico |
| cdrom | imageres/imageres_61.ico |
| cmd | CMD/cmd.ico |
| compmgmt | SHELL32/shell32_16778.ico |
| computer | imageres/imageres_109.ico |
| contact | mmcndmgr/mmcndmgr_30509.ico |
| container | dsuiext/dsuiext_4096.ico |
| control | imageres/imageres_80.ico |
| dhcp | netshell/netshell_1150.ico |
| disable | imageres/imageres_1027.ico |
| disk | dmdskres/dmdskres_362.ico |
| diskmgmt | dmdskres/dmdskres_420.ico |
| dns | netshell/netshell_1115.ico |
| dnsServer | netshell/netshell_1116.ico |
| domain | dsuiext/dsuiext_4111.ico |
| drive | SHELL32/shell32_8.ico |
| driveSystem | imageres/imageres_36.ico |
| edge | msedge/msedge_IDR_MAINFRAME.ico |
| enable | imageres/imageres_1405.ico |
| eventCritical | imageres/imageres_105.ico |
| eventError | imageres/imageres_98.ico |
| eventInfo | imageres/imageres_81.ico |
| eventWarning | imageres/imageres_84.ico |
| eventvwr | mmcndmgr/mmcndmgr_30585.ico |
| explorer | SHELL32/shell32_4.ico |
| file | SHELL32/shell32_1.ico |
| fileExe | imageres/imageres_15.ico |
| fileText | SHELL32/shell32_2.ico |
| find | SHELL32/shell32_23.ico |
| folder | SHELL32/shell32_4.ico |
| folderOpen | SHELL32/shell32_5.ico |
| forest | SHELL32/shell32_42.ico |
| fsp | mmcndmgr/mmcndmgr_30555.ico |
| gear | Taskmgr.exe/Taskmgr_30654.ico |
| gpModeling | mmcndmgr/mmcndmgr_30562.ico |
| gpResults | mmcndmgr/mmcndmgr_30560.ico |
| gpmc | mmcndmgr/mmcndmgr_30513.ico |
| gpo | mmcndmgr/mmcndmgr_30576.ico |
| help | SHELL32/shell32_24.ico |
| info | imageres/imageres_81.ico |
| key | imageres/imageres_82.ico |
| lease | mmcndmgr/mmcndmgr_30538.ico |
| log | mmcndmgr/mmcndmgr_30514.ico |
| mmc | SHELL32/shell32_180.ico |
| notepad | SHELL32/shell32_2.ico |
| pause | mmcndmgr/mmcndmgr_30531.ico |
| play | mmcndmgr/mmcndmgr_30529.ico |
| powershell | imageres/imageres_5372.ico |
| record | mmcndmgr/mmcndmgr_30518.ico |
| recycle | SHELL32/shell32_32.ico |
| ruleAllow | imageres/imageres_106.ico |
| ruleBlock | SHELL32/shell32_200.ico |
| savedQueries | imageres/imageres_1025.ico |
| scope | mmcndmgr/mmcndmgr_30546.ico |
| server | DDORes/DDORes_2076.ico |
| service | Taskmgr.exe/Taskmgr_30654.ico |
| services | Taskmgr.exe/Taskmgr_30653.ico |
| settings | SHELL32/shell32_16826.ico |
| share | imageres/imageres_178.ico |
| shield | imageres/imageres_78.ico |
| sites | SHELL32/shell32_14.ico |
| starterGpo | mmcndmgr/mmcndmgr_30586.ico |
| stop | mmcndmgr/mmcndmgr_30536.ico |
| task | SHELL32/shell32_330.ico |
| taskmgr | Taskmgr.exe/Taskmgr_30651.ico |
| thisPC | SHELL32/shell32_16.ico |
| user | imageres/imageres_88.ico |
| winlogo | imageres/imageres_5308.ico |
| wmiFilter | mmcndmgr/mmcndmgr_30541.ico |
| adComputerDisabled | composite: dsuiext_4097 + red X badge |
| adRoot | composite: mmcndmgr_30581 (book, recolored blue) + dsuiext_4099 badge |
| aduc | composite: mmcndmgr_30581 (book, recolored blue) + dsuiext_4099 badge |
| auditFailure | composite: shell32_194 + red X badge |
| builtin | composite: dsuiext_4096 + dsuiext_4108 badge |
| newGroup | composite: dsuiext_4108 + green plus |
| newOU | composite: dsuiext_4096 + green plus |
| newUser | composite: dsuiext_4099 + green plus |
| ou | composite: dsuiext_4096 + mmcndmgr_30537 badge |
| servermanager | composite: DDORes_2076 (server cabinet) + imageres_27 panel badge |
| zone | composite: shell32_4 + netshell_1115 badge |

Retained as original SVG in icons.js (tray/command glyphs needing currentColor,
or no source): winlogoWhite, search, power, net, vol, lab, ruleOff, back, forward, up,
refresh, exportList, properties, showTree, showActions, restart, delete, newItem, filter,
rename, view, link, move, resetPassword, chevronRight, chevronDown, check, dot.
