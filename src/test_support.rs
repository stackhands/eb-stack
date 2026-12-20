include!("../tests/support/write_executable.rs");

#[cfg(unix)]
#[test]
fn a_script_written_outside_this_process_runs() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(err) => panic!("tempdir: {err}"),
    };
    let path = dir.path().join("eb");
    if let Err(err) = write_executable(&path, "#!/bin/sh\nprintf 'ok\\n'\n") {
        panic!("write: {err}");
    }
    let output = match std::process::Command::new(&path).output() {
        Ok(output) => output,
        Err(err) => panic!("run: {err}"),
    };
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ok\n");
}
