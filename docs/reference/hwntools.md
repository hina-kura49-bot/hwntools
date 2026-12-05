# hwntools

::: hwntools
    options:
      members: false
      show_root_heading: false
      show_root_toc_entry: false

## Exported names

`from hwntools import *` imports:

| Name | Kind | Documented in |
|---|---|---|
| `serial`, `serialtube`, `remote`, `process`, `Tube` | tubes | [Tubes](tubes.md) |
| `UBoot` | class | [U-Boot](uboot.md) |
| `LinuxShell` | class | [Linux shell](linux_shell.md) |
| `autobaud` | function | [UART](uart.md) |
| `OpenOCD` | class | [OpenOCD](openocd.md) |
| `Flashrom` | class | [SPI flash](spiflash.md) |
| `context`, `log` | objects | [Context and logging](context.md) |
| `HwnError`, `HwnTimeoutError`, `ParseError`, `SafetyError`, `ToolNotFoundError` | exceptions | [Exceptions](exceptions.md) |
| `p8` … `p64`, `u8` … `u64`, `pack`, `unpack`, `flat`, `hexdump`, `xor`, `cyclic`, `cyclic_find`, `crc32`, `crc32c`, `crc16*`, `crc8`, `crc_generic`, `enhex`, `unhex`, `b64e`, `b64d`, `chunks`, `printable_ratio` | functions | [Utilities](util.md) |
| `firmware`, `linux_shell`, `openocd`, `sim`, `spiflash`, `uart`, `uboot`, `util` | modules | their pages |
| `__version__` | str | the installed version |

!!! note
    `hwntools.unpack` (from the star import) is the struct-style `util.unpack`, not
    `firmware.unpack`. Use `firmware.unpack(...)` for firmware images.
