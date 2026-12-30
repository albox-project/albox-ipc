pub mod fixture {
    include!(concat!(env!("OUT_DIR"), "/com_albox_system_fixture.rs"));
}

pub mod broker_fixture {
    include!(concat!(env!("OUT_DIR"), "/com_albox_system_ipc_broker.rs"));
}

fn   zz_probe( ) {   }
