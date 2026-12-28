"""Setup for pyvscpudp.

https://github.com/grodansparadis/pyvscpudp
"""

from os import path

from setuptools import find_packages, setup

here = path.abspath(path.dirname(__file__))

with open(path.join(here, 'README.md'), encoding='utf-8') as f:
    long_description = f.read()

setup(
    name='pyvscpudp',
    version='1.0.0',
    description='VSCP over UDP: send and receive VSCP events (AES, HMAC authentication, IPv4/IPv6)',
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/grodansparadis/pyvscpudp",
    project_urls={
        'Documentation': 'https://grodansparadis.github.io/pyvscpudp/',
        'Changes': 'https://github.com/grodansparadis/pyvscpudp/blob/main/README_CHANGES.md',
        'VSCP': 'https://www.vscp.org',
    },
    author='Ake Hedman, Grodans Paradis AB',
    author_email='akhe@grodansparadis.com',
    license='MIT',
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Developers',
        'Topic :: Home Automation',
        'Topic :: System :: Networking',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3 :: Only',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
    ],
    keywords='vscp iot m2m automation udp',
    packages=find_packages(exclude=['contrib', 'docs', 'tests', 'tests.*']),
    python_requires='>=3.8',
    install_requires=[
        'pyvscp>=0.3.14',
        'pycryptodome>=3.10'
    ],
)
