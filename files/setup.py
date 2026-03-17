from setuptools import setup, find_packages

setup(
    name="secretsentry",
    version="0.1.0",
    description="Real-time secret leak detector for local development",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[],  # Zero runtime deps — stdlib only
    extras_require={
        "dev": ["pytest>=7.0"]
    },
    entry_points={
        "console_scripts": [
            "secretsentry=secretsentry.cli:main",
        ]
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.10",
    ],
)
