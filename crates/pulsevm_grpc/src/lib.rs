mod io {
    pub mod prometheus {
        pub mod client {
            tonic::include_proto!("io.prometheus.client");
        }
    }
}

pub use io::prometheus::client as prometheus;

pub mod vm {
    tonic::include_proto!("vm");

    pub mod runtime {
        tonic::include_proto!("vm.runtime");
    }
}

pub mod appsender {
    tonic::include_proto!("appsender");
}

pub mod http {
    tonic::include_proto!("http");
}

pub mod warp {
    tonic::include_proto!("warp");
}

pub mod validatorstate {
    tonic::include_proto!("validatorstate");
}

pub mod sdk {
    tonic::include_proto!("sdk");
}
