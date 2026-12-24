
examples = [
    'enroll',
    'identify',
    'img-capture',
    'manage-prints',
    'verify',
    'clear-storage',
]

foreach example: examples
    executable(example,
        [ example + '.c', 'storage.c', 'utilities.c' ],
        dependencies: [
            libfprint_dep,
            glib_dep,
        ],
    )
endforeach

executable('cpp-test',
    'cpp-test.cpp',
    dependencies: libfprint_dep,
)

libusb_dep = dependency('libusb-1.0')
executable('test-00a6',
    [ 'test-00a6.c', '../libfprint/drivers/vfs00a6_tls.c' ],
    dependencies: [
        libfprint_dep,
        glib_dep,
        libusb_dep,
        openssl_dep,
    ],
)

if installed_tests
    install_subdir('prints',
        install_dir: installed_tests_testdir)
endif
