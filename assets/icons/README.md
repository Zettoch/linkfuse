# LinkFuse icons

![LinkFuse](linkfuse-128.png)

**The mark:** two strands, two internet links, bend toward each other and carry on side by side
as one band twice as thick, the combined connection. The app icon shows it on a deep ink tile:
the upper strand starts cyan, the lower one green, and both fuse into mint toward the round tip.

Everything here is generated from `crates/linkfuse-icon` (one geometry, drawn both as SVG and as
pixels). After changing the design, run:

```bash
cargo run -p linkfuse-icongen
```

A test fails if these files don't match the code.

| File | What it is |
|---|---|
| `linkfuse.svg` | The app icon, master artwork (512 × 512) |
| `linkfuse-16.png` … `linkfuse-512.png` | The app icon at 16, 32, 48, 64, 128, 256 and 512 px |
| `linkfuse.ico` | 16, 20, 24, 32, 40, 48, 64 and 256 px; built into `linkfuse-gui.exe` and `linkfuse.exe` |
| `linkfuse-mark.svg` | The mark alone, in LinkFuse green |
| `tray-<state>-on-<dark\|light>.svg` | The tray icon for each state, on a dark or a light taskbar |

The window and the tray draw their icons at run time from the same code, at the exact size the
display scale needs (the tray icon is 16 px at 100%, 24 px at 150%).

## Colours

| Name | Hex | Used for |
|---|---|---|
| Ink | `#17213B` → `#0A0F1C` | The app tile (top to bottom) |
| Cyan | `#2CD4F2` | The upper strand |
| Green | `#3BE38B` | The lower strand; "running" |
| Mint | `#C4FFE6` | The fused band |

Tray icon, on a dark taskbar / on a light taskbar:

| State | Dark taskbar | Light taskbar |
|---|---|---|
| Running | `#3BE38B` | `#138A43` |
| Starting or stopping | `#FFC14D` | `#B45309` |
| Stopped | `#F2F4F7` (white) | `#4B5563` (grey) |

Each tray colour keeps a contrast of at least 3.5:1 with Windows 11's taskbar in its theme
(`#202020` dark, `#F3F3F3` light, and their hover shades), so the icon stays readable at 16 px.
