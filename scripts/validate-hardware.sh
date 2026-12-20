#!/usr/bin/env bash
set -euo pipefail

lane=${1:-}
case "$lane" in
    bluez|usb|capture) ;;
    -h|--help)
        printf '%s\n' 'Usage: NETGET_HARDWARE_FIXTURE=1 scripts/validate-hardware.sh {bluez|usb|capture}'
        printf '%s\n' 'See docs/guides/HARDWARE_VALIDATION.md for equipment and evidence requirements.'
        exit 0
        ;;
    *)
        printf '%s\n' 'Choose a lane: bluez, usb or capture. See --help.' >&2
        exit 2
        ;;
esac

uncovered() {
    printf 'UNCOVERED %s: %s\n' "$lane" "$1" >&2
    exit 2
}

[[ ${NETGET_HARDWARE_FIXTURE:-} == 1 ]] || uncovered 'set NETGET_HARDWARE_FIXTURE=1 on the dedicated fixture host'
os=$(uname -s)
features=()
case "$lane" in
    bluez)
        [[ $os == Linux ]] || uncovered 'BlueZ advertising requires Linux'
        command -v bluetoothctl >/dev/null || uncovered 'install bluetoothctl and start bluetoothd'
        command -v timeout >/dev/null || uncovered 'install GNU timeout for the BlueZ preflight'
        controller=$(timeout 5s bluetoothctl show 2>/dev/null) || uncovered 'the BlueZ controller did not respond'
        [[ $controller == *'Powered: yes'* ]] || uncovered 'the default BlueZ controller is absent or powered off'
        uncovered 'the controller responded. Use the second-radio procedure in docs/guides/HARDWARE_VALIDATION.md to verify advertising'
        ;;
    usb)
        [[ -n ${NETGET_USB_TEST_DEVICE:-} ]] || uncovered 'set NETGET_USB_TEST_DEVICE=VID:PID[:INTERFACE] for the dedicated device'
        [[ ${NETGET_USB_TEST_OUT_EP:-} =~ ^([1-9]|1[0-5])$ ]] || uncovered 'set NETGET_USB_TEST_OUT_EP to the fixture bulk OUT endpoint number (decimal 1–15)'
        target=client
        test_name=client::usb::command_channel_test::injected_bulk_out_reaches_a_real_device
        evidence='the dedicated USB device accepted a four-byte bulk OUT transfer'
        ;;
    capture)
        case "$os" in
            Linux|Darwin|FreeBSD|OpenBSD|NetBSD) ;;
            *) uncovered 'the test needs a Unix host with libpcap and loopback capture access' ;;
        esac
        features=(--features libpcap)
        target=server
        test_name=server::datalink::e2e_test::datalink_captures_a_real_loopback_frame
        evidence='libpcap delivered the loopback datagram to the Ethernet server handler'
        ;;
esac

cd "$(dirname "$0")/.."
mkdir -p tmp
log=$(mktemp tmp/netget-hardware.XXXXXXXX)
trap 'rm -f "$log"' EXIT
if ./cargo-isolated.sh test --locked --no-default-features "${features[@]}" \
    --test "$target" -- "$test_name" --exact --ignored --test-threads=1 > "$log" 2>&1; then
    cat "$log"
    if grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$log"; then
        printf 'VERIFIED %s: %s\n' "$lane" "$evidence"
    else
        uncovered 'the selected hardware test did not run and pass exactly once'
    fi
else
    cat "$log"
    printf 'FAILED %s: no positive hardware evidence from this run\n' "$lane" >&2
    exit 1
fi
