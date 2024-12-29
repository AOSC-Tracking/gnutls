project('gnulib', 'c')
localedir = get_option('localedir')
add_global_arguments(
  '-DHAVE_CONFIG_H',
  '-DLOCALEDIR="' + localedir + '"',
  '-DNORETURN=__attribute__ ((__noreturn__))',
  '-DPRINTF_STYLE(f, a)=__attribute__ ((__format__ (__printf__, f, a)))',
  '-DUNUSED=__attribute__ ((__unused__))',
  language : 'c'
)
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

# include config.h and attribute.h
incdirs = include_directories('../', '../gnulib/lib', 'includes', '.')

gettext = dependency('intl')

src = [
  'errors.c',
  'mem.c',
  'global.c',
]

# errors = library('errors', src, include_directories: incdirs, dependencies: [gettext])

subdir('accelerated')
subdir('inih')
# subdir('algorithms') # depends on errors.c and more
# subdir('auth') # depends on errors.c and more
# subdir('dlwrap')
# subdir('ext') # depends on errors.c and more
# subdir('extras') # depends on errors.c
# subdir('liboqs') # oqs/oqs.h: No such file or directory
# subdir('minitasn1')
# subdir('nettle')
# subdir('system') # depends on errors.c
# subdir('tls13') # depends on errors.c and more
# subdir('x509') # p11-kit/pkcs11.h: No such file or directory

library('libgnutls', include_directories: incdirs, dependencies: [accelerated_dep, inih_dep])
