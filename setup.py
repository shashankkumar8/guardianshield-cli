from setuptools import setup, find_packages

setup(
    name="guardianshield-cli",
    version="1.0.0",
    description="An enterprise-grade repository security scanner utilizing only Python's standard library.",
    author="Elite Coders hackathon Participant",
    packages=find_packages(),
    py_modules=["guardianshield"],
    entry_points={
        "console_scripts": [
            "guardianshield=guardianshield:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
    ],
    python_requires=">=3.6",
)
