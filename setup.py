from setuptools import setup, find_packages
import pathlib

long_description = (pathlib.Path(__file__).parent / "README.md").read_text()

setup(
    name='burpscan',
    version='1.0.0',
    description='Professional CLI Web Vulnerability Scanner via Burp Suite API',
    long_description=long_description,
    long_description_content_type='text/markdown',
    author='BurpScan',
    packages=find_packages(),
    install_requires=[
        'requests>=2.28.0',
        'rich>=13.0.0',
        'click>=8.1.0',
        'python-dateutil>=2.8.0',
    ],
    entry_points={
        'console_scripts': [
            # 'burpscan' command → burpscan/cli.py → main()
            'burpscan=burpscan.cli:main',
        ],
    },
    python_requires='>=3.8',
    classifiers=[
        'Programming Language :: Python :: 3',
        'License :: OSI Approved :: MIT License',
        'Operating System :: OS Independent',
        'Topic :: Security',
    ],
)
