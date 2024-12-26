project('gnulib', 'c')

# include config.h and attribute.h
incdirs = include_directories('../../', '../../gnulib/lib')

subdir('uniname')
library('gnulib', dependencies: uniname_dep)
