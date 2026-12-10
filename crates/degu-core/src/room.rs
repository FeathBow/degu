//! Telling a full filesystem or an exhausted quota from every other failure.

use std::error::Error;
use std::io;

const ROOM_ERRNOS: [i32; 2] = [libc::ENOSPC, libc::EDQUOT];

/// Whether `error` or anything it wraps is `ENOSPC` or `EDQUOT`, as an errno or
/// as the text of one, since several layers keep only their cause's message.
pub fn ran_out_of_room(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        let errno = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
            .or_else(|| {
                error
                    .downcast_ref::<rustix::io::Errno>()
                    .map(|errno| errno.raw_os_error())
            });
        if errno.is_some_and(|errno| ROOM_ERRNOS.contains(&errno))
            || says_out_of_room(&error.to_string())
        {
            return true;
        }
        cause = error.source();
    }
    false
}

/// The same question of a report's reason, which is all a report keeps: it is the
/// errno's own `(os error N)` that a chain's root cause ends in.
pub fn says_out_of_room(reason: &str) -> bool {
    ROOM_ERRNOS
        .iter()
        .any(|errno| reason.contains(&format!("(os error {errno})")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("wrapped: {0}")]
    struct Wrapped(#[source] io::Error);

    #[test]
    fn room_errnos_count() {
        for errno in ROOM_ERRNOS {
            let error = io::Error::from_raw_os_error(errno);
            assert!(ran_out_of_room(&error), "{errno}");
            assert!(says_out_of_room(&error.to_string()), "{errno}");
        }
        assert!(ran_out_of_room(&rustix::io::Errno::NOSPC));
    }

    #[test]
    fn wrapped_errno_counts() {
        let error = Wrapped(io::Error::from_raw_os_error(libc::EDQUOT));
        assert!(ran_out_of_room(&error));
        assert!(says_out_of_room(&error.to_string()));
    }

    #[derive(Debug, thiserror::Error)]
    #[error("opaque")]
    struct Opaque(#[source] io::Error);

    // A message that does not repeat its cause still has it further down.
    #[test]
    fn deep_errno_counts() {
        let error = Opaque(io::Error::from_raw_os_error(libc::ENOSPC));
        assert!(ran_out_of_room(&error));
        assert!(!says_out_of_room(&error.to_string()));
    }

    // A layer that formatted its cause into a message dropped the errno.
    #[test]
    fn stringified_cause_counts() {
        let text = format!("failed: {}", io::Error::from_raw_os_error(libc::ENOSPC));
        assert!(ran_out_of_room(&*Box::<dyn Error>::from(text)));
    }

    // A disk failing is not a disk filling, and the advice to free space would
    // send the reader the wrong way.
    #[test]
    fn other_errnos_do_not() {
        for errno in [libc::EIO, libc::EACCES, libc::EMFILE] {
            let error = Wrapped(io::Error::from_raw_os_error(errno));
            assert!(!ran_out_of_room(&error), "{errno}");
            assert!(!says_out_of_room(&error.to_string()), "{errno}");
        }
        assert!(!says_out_of_room("no errno here"));
    }
}
