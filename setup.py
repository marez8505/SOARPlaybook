from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="soarplaybook",
    version="1.0.0",
    author="Edward Marez",
    author_email="edward.marez@example.com",
    description="A Security Orchestration, Automation, and Response (SOAR) playbook engine",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/edwardmarez/soarplaybook",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=[
        "pyyaml>=6.0",
        "jinja2>=3.1.0",
        "colorama>=0.4.6",
        "tabulate>=0.9.0",
    ],
    entry_points={
        "console_scripts": [
            "soarplaybook=soarplaybook.main:main",
        ],
    },
    include_package_data=True,
    package_data={
        "soarplaybook": ["playbooks/*.yml"],
    },
)
