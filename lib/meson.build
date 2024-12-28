project('gnulib', 'c')
add_global_arguments('-DHAVE_CONFIG_H', language : 'c')

# include config.h and attribute.h
incdirs = include_directories('../', '../gnulib/lib', 'includes', '.')

conf_data = configuration_data()
conf_data.set('VERSION', '3.8.8')
conf_data.set('MAJOR_VERSION', '3')
conf_data.set('MINOR_VERSION', '8')
conf_data.set('PATCH_VERSION', '8')
conf_data.set('NUMBER_VERSION', 0x030808)
configure_file(input: 'includes/gnutls/gnutls.h.in',
               output: 'gnutls.h',
               configuration: conf_data)

subdir('accelerated')
subdir('inih')
# subdir('algorithms') # depends on errors.c and more
# subdir('auth') # depends on errors.c and more
# subdir('dlwrap')
# subdir('ext') # depends on errors.c and more
# subdir('extras') # depends on errors.c
# subdir('liboqs')
# subdir('minitasn1')
# subdir('nettle')
# subdir('system')
# subdir('tls13')
# subdir('x509')

library('libgnutls', include_directories: incdirs, dependencies: [accelerated_dep, inih_dep])
