import sys
assert sys.version_info >= (3, 6), "setup.py requires python 3.6 or higher"

from pathlib import Path

from setuptools import setup, find_packages

_here = Path(__file__).parent

setup(name='crypt4gh',
      version='1.9.0',
      url='https://www.github.com/EGA-archive/crypt4gh',
      license='Apache License 2.0',
      author='Frédéric Haziza',
      author_email='silverdaz@gmail.com',
      description='GA4GH cryptographic utilities',
      long_description=(_here / 'README.md').read_text(),
      long_description_content_type='text/markdown',
      packages=find_packages(),
      include_package_data=True, # use MANIFEST.in
      zip_safe=False,
      entry_points={
          'console_scripts': [
              'crypt4gh=crypt4gh.__main__:main',
              'crypt4gh-keygen=crypt4gh.keys.__main__:main',
              'crypt4gh-completions=crypt4gh.completions.__main__:main',
          ]
      },
      classifiers=[
          'Development Status :: 5 - Production/Stable',

          'Natural Language :: English',
          'Operating System :: MacOS :: MacOS X',
          'Operating System :: POSIX',
          'Operating System :: POSIX :: BSD',
          'Operating System :: POSIX :: Linux',
          # 'Operating System :: Microsoft :: Windows',
          
          'Intended Audience :: Developers',
          'Intended Audience :: Healthcare Industry',
          'Intended Audience :: Information Technology',
          'Topic :: Security :: Cryptography',
          'Topic :: Scientific/Engineering :: Bio-Informatics',
          'Topic :: Scientific/Engineering :: Medical Science Apps.',
          
          'Intended Audience :: Science/Research',
          'Environment :: Console',
          
          'Programming Language :: Python :: Implementation :: CPython',
          
          'Programming Language :: Python :: 3',
          'Programming Language :: Python :: 3 :: Only',
 
          'Programming Language :: Python :: 3.9',
          'Programming Language :: Python :: 3.10',
          'Programming Language :: Python :: 3.11',
          'Programming Language :: Python :: 3.12',
          'Programming Language :: Python :: 3.13',
          'Programming Language :: Python :: 3.14',
          # 'Programming Language :: Python :: 3.14t',
      ],
      python_requires='>=3.9',
      # See https://packaging.python.org/discussions/install-requires-vs-requirements/
      install_requires=[ # include version when needed
          'docopt-ng', 
          'cryptography>=47',
          'pynacl>=1.3.0',
          'bcrypt',
      ],
)
