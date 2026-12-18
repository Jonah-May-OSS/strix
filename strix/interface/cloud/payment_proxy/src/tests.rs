use super::*;

#[test]
fn oversized_header_rejected_before_streaming() -> PyResult<()> {
    Python::attach(|py| {
        let response = py.import("unittest.mock")?.call_method0("Mock")?;
        let headers = PyDict::new(py);
        headers.set_item("Content-Length", "1048577")?;
        response.setattr("headers", headers)?;
        assert!(bounded(&response, LIMIT)?.is_none());
        response
            .getattr("iter_content")?
            .call_method0("assert_not_called")?;
        Ok(())
    })
}

#[test]
fn checks_decompressed_bytes_even_with_misleading_length() -> PyResult<()> {
    Python::attach(|py| {
        let response = py.import("unittest.mock")?.call_method0("Mock")?;
        let headers = PyDict::new(py);
        response.setattr("headers", &headers)?;
        let chunks = PyList::new(
            py,
            [
                PyBytes::new(py, b"ab"),
                PyBytes::new(py, b""),
                PyBytes::new(py, b"cd"),
            ],
        )?;
        response
            .getattr("iter_content")?
            .setattr("return_value", chunks)?;
        for value in ["bad", "", "1"] {
            headers.set_item("Content-Length", value)?;
            assert_eq!(bounded(&response, 4)?, Some(b"abcd".to_vec()));
            assert!(bounded(&response, 3)?.is_none());
        }
        Ok(())
    })
}

#[test]
fn bad_frame_stops_worker_without_sending_a_request() -> PyResult<()> {
    Python::attach(|py| {
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let child = mock.call0()?;
        child.getattr("poll")?.setattr("return_value", py.None())?;
        child.setattr("stdout", PyList::new(py, ["bad json"])?)?;
        let stopped = py.import("threading")?.call_method0("Event")?;
        let host = BillingHost {
            url: String::new(),
            token: String::new(),
            workspace: None,
            body: vec![],
            timeout: 1.,
            observer: None,
            limit: LIMIT,
        };
        host.serve(py, &child, &stopped)?;
        child.getattr("kill")?.call_method0("assert_called_once")?;
        child
            .getattr("stdin")?
            .getattr("write")?
            .call_method0("assert_not_called")?;
        Ok(())
    })
}
