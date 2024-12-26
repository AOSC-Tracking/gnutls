src = [
  '../../../gnulib/lib/uniname/uniname.c',
]

uniname = library('uniname', src, include_directories : incdirs)
uniname_dep = declare_dependency(include_directories : incdirs,
  link_with : uniname)
