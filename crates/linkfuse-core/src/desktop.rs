//! Facts about the Windows desktop that the LinkFuse window needs.

/// Whether the taskbar uses the light theme ("Choose your Windows mode" in Settings >
/// Personalization > Colors; it can differ from the apps' mode). `None` if it can't be read.
pub fn taskbar_is_light() -> Option<bool> {
    imp::taskbar_is_light()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows::core::w;

    pub fn taskbar_is_light() -> Option<bool> {
        let mut value: u32 = 0;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: only reads. RegGetValueW writes at most `size` (4) bytes into `value`, a DWORD
        // that outlives the call, and RRF_RT_REG_DWORD makes it fail instead of returning any
        // other kind of value.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
                w!("SystemUsesLightTheme"),
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut value).cast()),
                Some(&raw mut size),
            )
        };
        status.is_ok().then_some(value != 0)
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn taskbar_is_light() -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(windows)]
    fn the_taskbar_theme_can_be_read() {
        // Every Windows 10/11 account has this setting.
        assert!(super::taskbar_is_light().is_some());
    }
}
