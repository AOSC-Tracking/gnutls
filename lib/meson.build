conf_data = configuration_data()
conf_data.set('VERSION', '3.8.8')
conf_data.set('MAJOR_VERSION', '3')
conf_data.set('MINOR_VERSION', '8')
conf_data.set('PATCH_VERSION', '8')
conf_data.set('NUMBER_VERSION', 0x030808)
conf_data.set('DEFINE_IOVEC_T', '#include <sys/uio.h>\ntypedef struct iovec giovec_t;')
configure_file(input: 'includes/gnutls/gnutls.h.in',
               output: 'gnutls.h',
               configuration: conf_data)

subdir('accelerated')
subdir('inih')
subdir('minitasn1')
# subdir('algorithms') # depends on errors.c and more
# subdir('auth') # depends on errors.c and more
# subdir('dlwrap')
# subdir('ext') # depends on errors.c and more
# subdir('extras') # depends on errors.c
# subdir('liboqs') # oqs/oqs.h: No such file or directory
subdir('nettle') # compile lib nettle, TODO: compile nettle. depends on errors.c
# subdir('system') # depends on errors.c
# subdir('tls13') # depends on errors.c and more
# subdir('x509') # p11-kit/pkcs11.h: No such file or directory

library('libgnutls', include_directories: incdirs, link_with: [accelerated, inih])
